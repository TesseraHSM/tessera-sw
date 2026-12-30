// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Bring-up smoke test for the TBOR `MlKemGenerateKey` command.
//!
//! One host-only wire-shape check plus a happy-path round-trip for
//! every FIPS 203 parameter set.  Negative cases are still to come.
//!
//! The command is in-session: each test brings up a finalized CO
//! session and binds the request to it, as the ECC/AES tests do.

use test_with_tracing::test;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_codec::EncodeError;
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
use tsra_ddi_tbor_types::TBOR_OP_MLKEM_GENERATE_KEY;

use crate::commands::common::SCOPE_LOCAL;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// Length of the public matrix seed rho in an ML-KEM encapsulation key.
const SEED_LEN: usize = 32;

/// FIPS 203 polynomial size in coefficients.
const POLY_COEFFICIENT_COUNT: usize = 256;

/// Length of a polynomial encoded with 12 bits per coefficient.
const ENCODED_POLY_LEN: usize = POLY_COEFFICIENT_COUNT * 12 / 8;

/// Host-only: opcode, in-session control and TOC arity.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_request_wire_shape() {
    let req = TborMlKemGenerateKeyReq {
        session_id: 0,
        scope: SCOPE_LOCAL,
        key_kind: ML_KEM_768.key_kind,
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
    assert_eq!(view.toc_count(), 3);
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

#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_smoke_512() {
    generate_key_case(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_smoke_768() {
    generate_key_case(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_smoke_1024() {
    generate_key_case(&ML_KEM_1024);
}

/// Checks the request wire shape for every supported ML-KEM parameter set.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_shape_all_parameter_sets() {
    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let req = TborMlKemGenerateKeyReq {
            session_id: 0,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        };

        let mut buf = [0u8; 256];
        let bytes = req
            .encode_request(&mut buf, (1, 1))
            .unwrap_or_else(|e| panic!("{} encode: {e:?}", p.name));

        let view = RequestView::parse(bytes).expect("parse request");

        assert_eq!(view.opcode(), TBOR_OP_MLKEM_GENERATE_KEY);
        assert_eq!(view.toc_count(), 3);
        assert_eq!(req.get_session_id(), Some(0));
        assert_eq!(req.session_ctrl(), SessionControlKind::InSession);
    }
}

/// Verifies that a nonzero session ID is preserved by the request.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_nonzero_session_id() {
    let req = TborMlKemGenerateKeyReq {
        session_id: 42,
        scope: SCOPE_LOCAL,
        key_kind: ML_KEM_768.key_kind,
    };

    assert_eq!(req.get_session_id(), Some(42));
    assert_eq!(req.session_ctrl(), SessionControlKind::InSession);

    let mut buf = [0u8; 256];
    let bytes = req
        .encode_request(&mut buf, (1, 1))
        .expect("encode request");

    let view = RequestView::parse(bytes).expect("parse request");

    assert_eq!(view.opcode(), TBOR_OP_MLKEM_GENERATE_KEY);
    assert_eq!(view.toc_count(), 3);
}

/// Rejects request encoding into an insufficient buffer.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_rejects_short_buffer() {
    let req = TborMlKemGenerateKeyReq {
        session_id: 0,
        scope: SCOPE_LOCAL,
        key_kind: ML_KEM_768.key_kind,
    };

    let mut buf = [0u8; 1];

    assert!(
        matches!(
            req.encode_request(&mut buf, (1, 1)),
            Err(EncodeError::BufferTooSmall)
        ),
        "encoding should reject an insufficient buffer"
    );
}

/// Rejects an invalid ML-KEM key kind.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_rejects_invalid_key_kind() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    ctx.expect_fw_reject(
        &TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: 0xFF,
        },
        TborStatus::InvalidArg,
    );
}

/// Rejects all key kinds outside the supported ML-KEM parameter sets.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_rejects_unsupported_key_kinds() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for key_kind in 0..=0xFF {
        if [
            ML_KEM_512.key_kind,
            ML_KEM_768.key_kind,
            ML_KEM_1024.key_kind,
        ]
        .contains(&key_kind)
        {
            continue;
        }

        ctx.expect_fw_reject(
            &TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind,
            },
            TborStatus::InvalidArg,
        );
    }
}

/// Rejects an invalid scope for every supported parameter set.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_rejects_invalid_scope() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        ctx.expect_fw_reject(
            &TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: 0xFF,
                key_kind: p.key_kind,
            },
            TborStatus::UnsupportedKeyScope,
        );
    }
}

/// Rejects the zero scope discriminant if it is reserved.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_rejects_zero_scope() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    ctx.expect_fw_reject(
        &TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: 0x00,
            key_kind: ML_KEM_768.key_kind,
        },
        TborStatus::UnsupportedKeyScope,
    );
}

/// Rejects a scope outside the three-bit scope range.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_rejects_out_of_range_scope() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    ctx.expect_fw_reject(
        &TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: 0x08,
            key_kind: ML_KEM_768.key_kind,
        },
        TborStatus::UnsupportedKeyScope,
    );
}

/// Rejects an invalid session ID for every supported parameter set.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_rejects_invalid_session_id() {
    let ctx = TestCtx::new();
    let _session = finalized_co_session(&ctx);

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        ctx.expect_session_reject(
            &TborMlKemGenerateKeyReq {
                session_id: u16::MAX,
                scope: SCOPE_LOCAL,
                key_kind: p.key_kind,
            },
            &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
        );
    }
}

/// Verifies that repeated generation produces distinct keypairs.
fn generate_key_uniqueness_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let req = TborMlKemGenerateKeyReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        key_kind: p.key_kind,
    };

    let first = ctx.tbor(&req).expect("generate first keypair");
    let second = ctx.tbor(&req).expect("generate second keypair");

    assert_eq!(first.pub_key.len(), p.pub_key_len);
    assert_eq!(second.pub_key.len(), p.pub_key_len);
    assert_eq!(first.masked_key.len(), p.masked_key_len);
    assert_eq!(second.masked_key.len(), p.masked_key_len);

    assert!(
        first.pub_key != second.pub_key,
        "{} generated identical public keys",
        p.name
    );

    assert!(
        first.masked_key != second.masked_key,
        "{} generated identical masked keys",
        p.name
    );
}

/// Verifies that ML-KEM-512 generation produces distinct keypairs.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_unique_512() {
    generate_key_uniqueness_case(&ML_KEM_512);
}

/// Verifies that ML-KEM-768 generation produces distinct keypairs.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_unique_768() {
    generate_key_uniqueness_case(&ML_KEM_768);
}

/// Verifies that ML-KEM-1024 generation produces distinct keypairs.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_unique_1024() {
    generate_key_uniqueness_case(&ML_KEM_1024);
}

/// Generates multiple distinct keypairs within a single session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_repeated_same_session() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let p = &ML_KEM_768;

    let req = TborMlKemGenerateKeyReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        key_kind: p.key_kind,
    };

    let mut public_keys = Vec::new();
    let mut masked_keys = Vec::new();

    for i in 0..8 {
        let resp = ctx
            .tbor(&req)
            .unwrap_or_else(|e| panic!("iteration {i}: {e:?}"));

        assert_eq!(resp.pub_key.len(), p.pub_key_len);
        assert_eq!(resp.masked_key.len(), p.masked_key_len);

        assert!(resp.pub_key.iter().any(|&b| b != 0));
        assert!(resp.masked_key.iter().any(|&b| b != 0));

        assert!(
            !public_keys.contains(&resp.pub_key),
            "duplicate public key at iteration {i}"
        );

        assert!(
            !masked_keys.contains(&resp.masked_key),
            "duplicate masked key at iteration {i}"
        );

        assert_not_truncated_at_page(&resp.pub_key, p.name);
        assert_not_truncated_at_page(&resp.masked_key, p.name);

        public_keys.push(resp.pub_key);
        masked_keys.push(resp.masked_key);
    }
}

/// Switches between ML-KEM parameter sets within a single session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_switch_parameter_sets() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for p in [
        &ML_KEM_512,
        &ML_KEM_768,
        &ML_KEM_1024,
        &ML_KEM_768,
        &ML_KEM_512,
        &ML_KEM_1024,
    ] {
        let resp = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: p.key_kind,
            })
            .unwrap_or_else(|e| panic!("{}: {e:?}", p.name));

        assert_eq!(resp.pub_key.len(), p.pub_key_len);
        assert_eq!(resp.masked_key.len(), p.masked_key_len);

        assert!(resp.pub_key.iter().any(|&b| b != 0));
        assert!(resp.masked_key.iter().any(|&b| b != 0));

        assert_not_truncated_at_page(&resp.pub_key, p.name);
        assert_not_truncated_at_page(&resp.masked_key, p.name);
    }
}

/// Verifies that an invalid key kind does not corrupt the session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_recovers_after_invalid_key_kind() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let mut req = TborMlKemGenerateKeyReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        key_kind: 0xFF,
    };

    ctx.expect_fw_reject(&req, TborStatus::InvalidArg);

    req.key_kind = ML_KEM_768.key_kind;

    let resp = ctx
        .tbor(&req)
        .expect("valid generation after invalid key kind");

    assert_eq!(resp.pub_key.len(), ML_KEM_768.pub_key_len);
    assert_eq!(resp.masked_key.len(), ML_KEM_768.masked_key_len);
}

/// Verifies that an invalid scope does not corrupt the session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_recovers_after_invalid_scope() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let mut req = TborMlKemGenerateKeyReq {
        session_id: session.session_id,
        scope: 0xFF,
        key_kind: ML_KEM_768.key_kind,
    };

    ctx.expect_fw_reject(&req, TborStatus::UnsupportedKeyScope);

    req.scope = SCOPE_LOCAL;

    let resp = ctx
        .tbor(&req)
        .expect("valid generation after invalid scope");

    assert_eq!(resp.pub_key.len(), ML_KEM_768.pub_key_len);
    assert_eq!(resp.masked_key.len(), ML_KEM_768.masked_key_len);
}

/// Verifies that an invalid session request does not affect the valid session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_recovers_after_invalid_session() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let mut req = TborMlKemGenerateKeyReq {
        session_id: u16::MAX,
        scope: SCOPE_LOCAL,
        key_kind: ML_KEM_768.key_kind,
    };

    ctx.expect_session_reject(
        &req,
        &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
    );

    req.session_id = session.session_id;

    let resp = ctx
        .tbor(&req)
        .expect("valid generation after invalid session");

    assert_eq!(resp.pub_key.len(), ML_KEM_768.pub_key_len);
    assert_eq!(resp.masked_key.len(), ML_KEM_768.masked_key_len);
}

/// Verifies that generated public keys contain canonical FIPS 203 coefficients.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_public_key_canonical_encoding() {
    const Q: u16 = 3329;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let resp = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: p.key_kind,
            })
            .unwrap_or_else(|e| panic!("{}: {e:?}", p.name));

        assert_eq!(resp.pub_key.len(), p.pub_key_len);

        // FIPS 203: ek = ByteEncode12(t_hat) || rho.
        let encoded_len = resp.pub_key.len() - SEED_LEN;
        let encoded = &resp.pub_key[..encoded_len];

        assert_eq!(encoded.len() % 3, 0);

        // Each three-byte block contains two 12-bit coefficients.
        for (i, chunk) in encoded.chunks_exact(3).enumerate() {
            let d0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);

            let d1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);

            assert!(
                d0 < Q,
                "{}: noncanonical coefficient {}: {}",
                p.name,
                i * 2,
                d0
            );

            assert!(
                d1 < Q,
                "{}: noncanonical coefficient {}: {}",
                p.name,
                i * 2 + 1,
                d1
            );
        }
    }
}

/// Verifies that independent sessions generate distinct public keys.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_unique_across_sessions() {
    let first_public_key = {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);

        let resp = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: ML_KEM_768.key_kind,
            })
            .expect("generate key in first session");

        assert_eq!(resp.pub_key.len(), ML_KEM_768.pub_key_len);

        resp.pub_key.clone()
    };

    let second_public_key = {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);

        let resp = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: ML_KEM_768.key_kind,
            })
            .expect("generate key in second session");

        assert_eq!(resp.pub_key.len(), ML_KEM_768.pub_key_len);

        resp.pub_key.clone()
    };

    assert_ne!(
        first_public_key, second_public_key,
        "independent sessions generated identical public keys"
    );
}

/// Verifies that an exactly sized output buffer is sufficient for encoding.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_exact_size_all_parameter_sets() {
    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let req = TborMlKemGenerateKeyReq {
            session_id: 42,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        };

        let mut large = [0u8; 256];
        let expected = req
            .encode_request(&mut large, (1, 1))
            .expect("ML-KEM request encoding failed")
            .to_vec();
        let mut exact = vec![0u8; expected.len()];
        let bytes = req
            .encode_request(&mut exact, (1, 1))
            .expect("ML-KEM request encoding failed");

        assert_eq!(bytes, expected.as_slice(), "{} exact buffer", p.name);
        let view = RequestView::parse(bytes).expect("parse exact-sized request");
        assert_eq!(view.opcode(), TBOR_OP_MLKEM_GENERATE_KEY);
        assert_eq!(view.toc_count(), 3);
    }
}

/// Verifies that a buffer one byte below the encoded size is rejected.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_one_byte_short_all_parameter_sets() {
    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let req = TborMlKemGenerateKeyReq {
            session_id: 42,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        };

        let mut large = [0u8; 256];
        let len = req
            .encode_request(&mut large, (1, 1))
            .expect("ML-KEM request encoding failed")
            .len();
        assert!(len > 0);
        let mut short = vec![0u8; len - 1];

        assert!(
            matches!(
                req.encode_request(&mut short, (1, 1)),
                Err(EncodeError::BufferTooSmall)
            ),
            "{} accepted a one-byte-short buffer",
            p.name
        );
    }
}

/// Changing only the session ID must change the encoded request.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_session_field_changes() {
    let mut req = TborMlKemGenerateKeyReq {
        session_id: 0x0102,
        scope: SCOPE_LOCAL,
        key_kind: ML_KEM_768.key_kind,
    };
    let mut first_buf = [0u8; 256];
    let first = req
        .encode_request(&mut first_buf, (1, 1))
        .expect("ML-KEM request encoding failed")
        .to_vec();

    req.session_id = 0x0201;
    let mut second_buf = [0u8; 256];
    let second = req
        .encode_request(&mut second_buf, (1, 1))
        .expect("ML-KEM request encoding failed");

    assert_ne!(first.as_slice(), second, "session ID missing from wire");
    assert_eq!(req.get_session_id(), Some(0x0201));
}

/// Each parameter set must have a distinct wire representation.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_key_kind_field_changes() {
    let mut requests = Vec::new();
    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let req = TborMlKemGenerateKeyReq {
            session_id: 42,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        };
        let mut buf = [0u8; 256];
        let bytes = req
            .encode_request(&mut buf, (1, 1))
            .expect("ML-KEM request encoding failed")
            .to_vec();

        assert!(
            !requests.contains(&bytes),
            "{} has a duplicate wire representation",
            p.name
        );
        requests.push(bytes);
    }
}

/// Encoding into a reused buffer must not retain the previous request fields.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_wire_reused_buffer() {
    let mut reused = [0u8; 256];
    let mut req = TborMlKemGenerateKeyReq {
        session_id: 0x1234,
        scope: SCOPE_LOCAL,
        key_kind: ML_KEM_1024.key_kind,
    };
    req.encode_request(&mut reused, (1, 1))
        .expect("first encode");

    req.session_id = 1;
    req.key_kind = ML_KEM_512.key_kind;
    let actual = req
        .encode_request(&mut reused, (1, 1))
        .expect("ML-KEM request encoding failed")
        .to_vec();

    let mut fresh = [0u8; 256];
    let expected = req
        .encode_request(&mut fresh, (1, 1))
        .expect("ML-KEM request encoding failed");
    assert_eq!(actual.as_slice(), expected, "stale request bytes");
}

/// Repeated generation must return distinct, complete keypairs.
fn generate_key_extended_repeated_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = TborMlKemGenerateKeyReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        key_kind: p.key_kind,
    };

    let mut public_keys = Vec::new();
    let mut masked_keys = Vec::new();
    for i in 0..8 {
        let resp = ctx
            .tbor(&req)
            .unwrap_or_else(|e| panic!("{} iteration {i}: {e:?}", p.name));

        assert_eq!(resp.pub_key.len(), p.pub_key_len);
        assert_eq!(resp.masked_key.len(), p.masked_key_len);
        assert!(resp.pub_key.iter().any(|&b| b != 0));
        assert!(resp.masked_key.iter().any(|&b| b != 0));
        assert_not_truncated_at_page(&resp.pub_key, p.name);
        assert_not_truncated_at_page(&resp.masked_key, p.name);

        assert!(
            !public_keys.contains(&resp.pub_key),
            "{} duplicate public key at {i}",
            p.name
        );
        assert!(
            !masked_keys.contains(&resp.masked_key),
            "{} duplicate masked key at {i}",
            p.name
        );
        public_keys.push(resp.pub_key);
        masked_keys.push(resp.masked_key);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_repeated_same_session_512() {
    generate_key_extended_repeated_case(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_repeated_same_session_1024() {
    generate_key_extended_repeated_case(&ML_KEM_1024);
}

/// Checks that interleaved generation does not reuse the public matrix seed rho.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_interleaved_public_seed_uniqueness() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let mut seeds = Vec::new();

    for _ in 0..3 {
        for p in [&ML_KEM_512, &ML_KEM_1024, &ML_KEM_768] {
            let resp = ctx
                .tbor(&TborMlKemGenerateKeyReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    key_kind: p.key_kind,
                })
                .unwrap_or_else(|e| panic!("{}: {e:?}", p.name));

            assert_eq!(resp.pub_key.len(), p.pub_key_len);
            assert_eq!(resp.masked_key.len(), p.masked_key_len);
            let rho = resp.pub_key[resp.pub_key.len() - SEED_LEN..].to_vec();
            assert!(!seeds.contains(&rho), "{} reused public seed rho", p.name);
            seeds.push(rho);
        }
    }
}

/// Generates public keys in two sequentially created finalized CO sessions.
fn generate_key_extended_across_sessions_case(p: &MlKemParams) {
    let mut public_keys = Vec::new();
    for _ in 0..2 {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let resp = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: p.key_kind,
            })
            .unwrap_or_else(|e| panic!("{}: {e:?}", p.name));

        assert_eq!(resp.pub_key.len(), p.pub_key_len);
        assert_eq!(resp.masked_key.len(), p.masked_key_len);
        assert!(resp.pub_key.iter().any(|&b| b != 0));
        assert_not_truncated_at_page(&resp.pub_key, p.name);
        assert!(
            !public_keys.contains(&resp.pub_key),
            "{} duplicate public key across sessions",
            p.name
        );
        public_keys.push(resp.pub_key.clone());
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_unique_across_sessions_512() {
    generate_key_extended_across_sessions_case(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_unique_across_sessions_1024() {
    generate_key_extended_across_sessions_case(&ML_KEM_1024);
}

/// Rejects scopes that would become Local if invalid high bits were ignored.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_rejects_local_scope_with_high_bits() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        for high_bit in [0x08u8, 0x10, 0x20, 0x40, 0x80] {
            let scope = SCOPE_LOCAL | high_bit;
            ctx.expect_fw_reject(
                &TborMlKemGenerateKeyReq {
                    session_id: session.session_id,
                    scope,
                    key_kind: p.key_kind,
                },
                TborStatus::UnsupportedKeyScope,
            );
        }
    }
}

/// Valid generation must continue after mixed invalid requests in one session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_recovers_after_mixed_invalid_requests() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let valid = TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        };
        let mut previous = ctx.tbor(&valid).expect("generate baseline keypair");
        let invalid_requests = [
            (
                TborMlKemGenerateKeyReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    key_kind: 0xFF,
                },
                DdiError::TborStatus(TborStatus::InvalidArg),
            ),
            (
                TborMlKemGenerateKeyReq {
                    session_id: session.session_id,
                    scope: 0xFF,
                    key_kind: p.key_kind,
                },
                DdiError::TborStatus(TborStatus::UnsupportedKeyScope),
            ),
            (
                TborMlKemGenerateKeyReq {
                    session_id: u16::MAX,
                    scope: SCOPE_LOCAL,
                    key_kind: p.key_kind,
                },
                DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
            ),
        ];

        for (invalid, expected) in invalid_requests {
            if let DdiError::TborStatus(status) = expected {
                ctx.expect_fw_reject(&invalid, status);
            } else {
                ctx.expect_session_reject(&invalid, &expected);
            }

            let resp = ctx.tbor(&valid).expect("generate after rejected request");
            assert_eq!(resp.pub_key.len(), p.pub_key_len);
            assert_eq!(resp.masked_key.len(), p.masked_key_len);
            assert!(resp.pub_key.iter().any(|&b| b != 0));
            assert!(resp.masked_key.iter().any(|&b| b != 0));
            assert!(
                previous.pub_key != resp.pub_key,
                "{} reused public key",
                p.name
            );
            assert!(
                previous.masked_key != resp.masked_key,
                "{} reused masked key",
                p.name
            );
            assert_not_truncated_at_page(&resp.pub_key, p.name);
            assert_not_truncated_at_page(&resp.masked_key, p.name);
            previous = resp;
        }
    }
}

/// Independently checks the FIPS 203 public key layout: 384*k + 32 bytes.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generate_key_public_key_fips203_layout() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (p, k) in [(&ML_KEM_512, 2usize), (&ML_KEM_768, 3), (&ML_KEM_1024, 4)] {
        let expected_len = k * ENCODED_POLY_LEN + SEED_LEN;
        let resp = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: p.key_kind,
            })
            .unwrap_or_else(|e| panic!("{}: {e:?}", p.name));

        assert_eq!(p.pub_key_len, expected_len, "{} parameter table", p.name);
        assert_eq!(
            resp.pub_key.len(),
            expected_len,
            "{} FIPS 203 length",
            p.name
        );
        let (encoded, rho) = resp.pub_key.split_at(k * ENCODED_POLY_LEN);
        assert_eq!(encoded.len() * 2 / 3, k * POLY_COEFFICIENT_COUNT);
        assert_eq!(rho.len(), SEED_LEN);
    }
}
