// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Malformed-request rejection across every TBOR command.
//!
//! For each known opcode that takes request fields (everything except
//! `ApiRev` and `PartInfo`), a request whose TOC holds only `none`
//! entries is sent using the opcode's session-control kind. Firmware must
//! reject it with a TBOR error status, and the established session must
//! remain usable afterwards. Exercise multiple TOC sizes and repeated
//! rejections, checking SHA-256 digest correctness after recovery.

use test_with_tracing::test;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_codec::EncodeError;
use tsra_ddi_tbor_codec::RequestEncoder;
use tsra_ddi_tbor_codec::MAX_TOC_ENTRIES;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborEccVerifyReq;
use tsra_ddi_tbor_types::TborHashReq;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborSessionCloseResp;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::TBOR_OP_AES_ENCRYPT_DECRYPT;
use tsra_ddi_tbor_types::TBOR_OP_AES_GCM_ENCRYPT_DECRYPT;
use tsra_ddi_tbor_types::TBOR_OP_AES_GENERATE_KEY;
use tsra_ddi_tbor_types::TBOR_OP_AES_XTS_ENCRYPT_DECRYPT;
use tsra_ddi_tbor_types::TBOR_OP_AES_XTS_GENERATE_KEY;
use tsra_ddi_tbor_types::TBOR_OP_CONCAT_KDF_DERIVE;
use tsra_ddi_tbor_types::TBOR_OP_DARC_KEX_KEY_GEN;
use tsra_ddi_tbor_types::TBOR_OP_DARC_KEY_UNWRAP;
use tsra_ddi_tbor_types::TBOR_OP_DARC_KEY_WRAP;
use tsra_ddi_tbor_types::TBOR_OP_DARC_TMK_EXPORT;
use tsra_ddi_tbor_types::TBOR_OP_DARC_TMK_GEN;
use tsra_ddi_tbor_types::TBOR_OP_DARC_TMK_IMPORT;
use tsra_ddi_tbor_types::TBOR_OP_ECC_GENERATE_KEY;
use tsra_ddi_tbor_types::TBOR_OP_ECC_SIGN;
use tsra_ddi_tbor_types::TBOR_OP_ECC_VERIFY;
use tsra_ddi_tbor_types::TBOR_OP_ECDH_DERIVE;
use tsra_ddi_tbor_types::TBOR_OP_ECDSA_SIGN;
use tsra_ddi_tbor_types::TBOR_OP_ECDSA_VERIFY;
use tsra_ddi_tbor_types::TBOR_OP_GET_CERTIFICATE;
use tsra_ddi_tbor_types::TBOR_OP_GET_CERT_CHAIN_INFO;
use tsra_ddi_tbor_types::TBOR_OP_GET_PUBLIC_KEY;
use tsra_ddi_tbor_types::TBOR_OP_GET_UNWRAPPING_KEY;
use tsra_ddi_tbor_types::TBOR_OP_HASH;
use tsra_ddi_tbor_types::TBOR_OP_HKDF_DERIVE;
use tsra_ddi_tbor_types::TBOR_OP_HMAC;
use tsra_ddi_tbor_types::TBOR_OP_HMAC_GENERATE_KEY;
use tsra_ddi_tbor_types::TBOR_OP_KEY_REPORT;
use tsra_ddi_tbor_types::TBOR_OP_MLDSA_GENERATE_KEY;
use tsra_ddi_tbor_types::TBOR_OP_MLDSA_SIGN;
use tsra_ddi_tbor_types::TBOR_OP_MLDSA_VERIFY;
use tsra_ddi_tbor_types::TBOR_OP_MLKEM_DECAPSULATE;
use tsra_ddi_tbor_types::TBOR_OP_MLKEM_ENCAPSULATE;
use tsra_ddi_tbor_types::TBOR_OP_MLKEM_GENERATE_KEY;
use tsra_ddi_tbor_types::TBOR_OP_PART_FINAL;
use tsra_ddi_tbor_types::TBOR_OP_PART_INIT;
use tsra_ddi_tbor_types::TBOR_OP_PSK_CHANGE;
use tsra_ddi_tbor_types::TBOR_OP_RSA_ENCRYPT_DECRYPT;
use tsra_ddi_tbor_types::TBOR_OP_RSA_MOD_EXP;
use tsra_ddi_tbor_types::TBOR_OP_RSA_SIGN;
use tsra_ddi_tbor_types::TBOR_OP_RSA_VERIFY;
use tsra_ddi_tbor_types::TBOR_OP_SD_CREATE_PEER_BACKUP;
use tsra_ddi_tbor_types::TBOR_OP_SD_CREATE_REMOTE_BACKUP;
use tsra_ddi_tbor_types::TBOR_OP_SD_RESEAL_REMOTE_BACKUP;
use tsra_ddi_tbor_types::TBOR_OP_SD_RESTORE_LOCAL_BACKUP;
use tsra_ddi_tbor_types::TBOR_OP_SD_RESTORE_PEER_BACKUP;
use tsra_ddi_tbor_types::TBOR_OP_SD_RESTORE_REMOTE_BACKUP;
use tsra_ddi_tbor_types::TBOR_OP_SD_SEALING_KEY_GEN;
use tsra_ddi_tbor_types::TBOR_OP_SESSION_CLOSE;
use tsra_ddi_tbor_types::TBOR_OP_SESSION_OPEN_FINISH;
use tsra_ddi_tbor_types::TBOR_OP_SESSION_OPEN_INIT;
use tsra_ddi_tbor_types::TBOR_OP_UNWRAP_KEY;
use tsra_ddi_tbor_types::TBOR_OP_VERIFY_KEY;

use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// Every known opcode that carries request fields, i.e. all of them
/// except `ApiRev` and `PartInfo`.
const OPCODES: &[u8] = &[
    TBOR_OP_SESSION_OPEN_INIT,
    TBOR_OP_SESSION_OPEN_FINISH,
    TBOR_OP_SESSION_CLOSE,
    TBOR_OP_PSK_CHANGE,
    TBOR_OP_PART_INIT,
    TBOR_OP_PART_FINAL,
    TBOR_OP_SD_SEALING_KEY_GEN,
    TBOR_OP_SD_CREATE_REMOTE_BACKUP,
    TBOR_OP_SD_RESEAL_REMOTE_BACKUP,
    TBOR_OP_SD_RESTORE_REMOTE_BACKUP,
    TBOR_OP_SD_RESTORE_LOCAL_BACKUP,
    TBOR_OP_SD_CREATE_PEER_BACKUP,
    TBOR_OP_SD_RESTORE_PEER_BACKUP,
    TBOR_OP_KEY_REPORT,
    TBOR_OP_HMAC_GENERATE_KEY,
    TBOR_OP_HMAC,
    TBOR_OP_GET_UNWRAPPING_KEY,
    TBOR_OP_UNWRAP_KEY,
    TBOR_OP_AES_GENERATE_KEY,
    TBOR_OP_AES_ENCRYPT_DECRYPT,
    TBOR_OP_ECC_GENERATE_KEY,
    TBOR_OP_ECC_SIGN,
    TBOR_OP_ECDSA_SIGN,
    TBOR_OP_ECDSA_VERIFY,
    TBOR_OP_ECC_VERIFY,
    TBOR_OP_ECDH_DERIVE,
    TBOR_OP_RSA_MOD_EXP,
    TBOR_OP_RSA_ENCRYPT_DECRYPT,
    TBOR_OP_RSA_SIGN,
    TBOR_OP_RSA_VERIFY,
    TBOR_OP_HASH,
    TBOR_OP_HKDF_DERIVE,
    TBOR_OP_CONCAT_KDF_DERIVE,
    TBOR_OP_GET_CERT_CHAIN_INFO,
    TBOR_OP_GET_CERTIFICATE,
    TBOR_OP_DARC_KEX_KEY_GEN,
    TBOR_OP_DARC_TMK_IMPORT,
    TBOR_OP_DARC_KEY_UNWRAP,
    TBOR_OP_DARC_TMK_GEN,
    TBOR_OP_DARC_TMK_EXPORT,
    TBOR_OP_DARC_KEY_WRAP,
    TBOR_OP_MLDSA_GENERATE_KEY,
    TBOR_OP_MLDSA_SIGN,
    TBOR_OP_MLDSA_VERIFY,
    TBOR_OP_MLKEM_GENERATE_KEY,
    TBOR_OP_MLKEM_ENCAPSULATE,
    TBOR_OP_MLKEM_DECAPSULATE,
    TBOR_OP_AES_GCM_ENCRYPT_DECRYPT,
    TBOR_OP_AES_XTS_ENCRYPT_DECRYPT,
    TBOR_OP_AES_XTS_GENERATE_KEY,
    TBOR_OP_GET_PUBLIC_KEY,
    TBOR_OP_VERIFY_KEY,
];

const SHA256_ABC: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

const SHA256_HELLO: [u8; 32] = [
    0x2c, 0xf2, 0x4d, 0xba, 0x5f, 0xb0, 0xa3, 0x0e, 0x26, 0xe8, 0x3b, 0x2a, 0xc5, 0xb9, 0xe2, 0x9e,
    0x1b, 0x16, 0x1e, 0x5c, 0x1f, 0xa7, 0x42, 0x5e, 0x73, 0x04, 0x33, 0x62, 0x93, 0x8b, 0x98, 0x24,
];

const REJECTION_ROUNDS: usize = 3;

const ECC_VERIFY_MASKED_KEY_LEN: usize = 264;
const ECC_VERIFY_INPUT_LEN: usize = 96;

/// A request for `opcode` with a configurable number of `none` TOC entries.
struct AllNoneReq {
    opcode: u8,
    session_id: u16,
    toc_entries: usize,
}

impl TborOpReq for AllNoneReq {
    // Transports take the opcode from the encoded header, which carries
    // the runtime `opcode`; this constant is only used for diagnostics.
    const OPCODE: u8 = 0;
    type OpResp = TborSessionCloseResp;

    fn get_session_id(&self) -> Option<u16> {
        match self.session_ctrl() {
            SessionControlKind::InSession | SessionControlKind::Close => Some(self.session_id),
            SessionControlKind::NoSession | SessionControlKind::Open => None,
        }
    }

    /// Mirrors the `session_ctrl` declared by the opcode's request type.
    fn session_ctrl(&self) -> SessionControlKind {
        match self.opcode {
            TBOR_OP_SESSION_OPEN_INIT => SessionControlKind::Open,
            TBOR_OP_SESSION_CLOSE => SessionControlKind::Close,
            TBOR_OP_GET_CERT_CHAIN_INFO | TBOR_OP_GET_CERTIFICATE => SessionControlKind::NoSession,
            _ => SessionControlKind::InSession,
        }
    }

    fn encode_request<'b>(
        &self,
        buf: &'b mut [u8],
        api_rev: (u16, u16),
    ) -> Result<&'b [u8], EncodeError> {
        let mut encoder = RequestEncoder::new(buf, api_rev, self.opcode);
        for _ in 0..self.toc_entries {
            encoder = encoder.none()?;
        }
        encoder.finish()
    }
}

/// Require a non-zero TBOR status rather than accepting
/// arbitrary transport, encoding, or decoding failures. On a device
/// driver, SessionOpenInit is rejected first by the driver's
/// one-session-per-handle limit, a host-side `DdiStatus`.
fn assert_malformed_request_rejected(
    ctx: &TestCtx,
    session_id: u16,
    opcode: u8,
    toc_entries: usize,
) {
    let result = ctx.tbor(&AllNoneReq {
        opcode,
        session_id,
        toc_entries,
    });

    match result {
        Err(DdiError::TborStatus(status)) => {
            assert_ne!(
                status.0, 0,
                "opcode {opcode:#04x}, TOC entries {toc_entries}: \
                 rejection carries a zero status"
            );
        }
        // The handle already holds the CO session.
        Err(DdiError::DdiStatus(DdiStatus::FileHandleSessionLimitReached))
            if opcode == TBOR_OP_SESSION_OPEN_INIT => {}
        other => panic!(
            "opcode {opcode:#04x}, TOC entries {toc_entries}: \
             expected a FW TBOR status rejection, got {other:?}"
        ),
    }
}

/// Verify that the session remains usable and produces
/// the correct digest, not merely a correctly sized response.
fn assert_session_usable(ctx: &TestCtx, session_id: u16, probe_index: usize, context: &str) {
    // Alternate messages to detect stale or cached responses.
    let (msg, expected_digest) = if probe_index.is_multiple_of(2) {
        (b"abc".as_slice(), &SHA256_ABC)
    } else {
        (b"hello".as_slice(), &SHA256_HELLO)
    };

    let digest = ctx
        .tbor(&TborHashReq {
            session_id,
            algo: HASH_ALGO_SHA256,
            out_len: None,
            msg: msg.to_vec(),
        })
        .unwrap_or_else(|e| panic!("{context}: session unusable: {e:?}"))
        .digest;

    assert_eq!(
        &digest[..],
        &expected_digest[..],
        "{context}: incorrect SHA-256 digest"
    );
}

/// Exercise every request-bearing opcode using the
/// specified number of none entries.
fn exercise_all_opcodes(toc_entries: usize) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let session_id = session.session_id;

    // Establish that the session works before sending
    // malformed requests.
    assert_session_usable(&ctx, session_id, 0, "baseline");

    for (index, &opcode) in OPCODES.iter().enumerate() {
        assert_malformed_request_rejected(&ctx, session_id, opcode, toc_entries);

        assert_session_usable(
            &ctx,
            session_id,
            index + 1,
            &format!("opcode {opcode:#04x}, TOC entries {toc_entries}"),
        );
    }
}

// -----------------------------------------------------------------------------
// TOC boundary coverage
// -----------------------------------------------------------------------------

/// Every command rejects a maximum-sized all-`none` request with a TBOR
/// error status, and the established session stays usable.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_for_every_command_are_rejected_and_session_survives() {
    exercise_all_opcodes(MAX_TOC_ENTRIES);
}

/// Empty TOC requests must be rejected by the request encoder
/// without affecting the active session.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_empty_toc_are_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let session_id = session.session_id;

    assert_session_usable(&ctx, session_id, 0, "baseline");

    for (index, &opcode) in OPCODES.iter().enumerate() {
        let result = ctx.tbor(&AllNoneReq {
            opcode,
            session_id,
            toc_entries: 0,
        });

        match result {
            Err(DdiError::TborEncodeError) => {}
            other => panic!(
                "opcode {opcode:#04x}: expected TborEncodeError \
                 for empty TOC, got {other:?}"
            ),
        }

        assert_session_usable(
            &ctx,
            session_id,
            index + 1,
            &format!("opcode {opcode:#04x}: after empty TOC rejection"),
        );
    }
}

/// A single none entry must not satisfy required fields.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_single_none_entry_are_rejected() {
    exercise_all_opcodes(1);
}

/// Exercise an intermediate TOC size.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_half_full_toc_are_rejected() {
    exercise_all_opcodes(MAX_TOC_ENTRIES / 2);
}

/// Exercise the boundary immediately below the maximum
/// supported number of TOC entries.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_near_max_toc_are_rejected() {
    exercise_all_opcodes(MAX_TOC_ENTRIES - 1);
}

// -----------------------------------------------------------------------------
// Repeated rejection and session recovery
// -----------------------------------------------------------------------------

/// Repeated malformed requests must not leave the session
/// or command-processing state unusable.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_repeated_same_opcode() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let session_id = session.session_id;

    assert_session_usable(&ctx, session_id, 0, "baseline");

    for round in 0..REJECTION_ROUNDS {
        assert_malformed_request_rejected(&ctx, session_id, TBOR_OP_HASH, MAX_TOC_ENTRIES);

        assert_malformed_request_rejected(&ctx, session_id, TBOR_OP_HASH, 1);

        assert_session_usable(
            &ctx,
            session_id,
            round + 1,
            &format!("repeated malformed hash round {round}"),
        );
    }
}

/// Different malformed commands sent consecutively must
/// not corrupt shared request-processing state.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_mixed_opcodes_without_recovery() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let session_id = session.session_id;

    let opcodes = [
        TBOR_OP_HASH,
        TBOR_OP_AES_ENCRYPT_DECRYPT,
        TBOR_OP_AES_GCM_ENCRYPT_DECRYPT,
        TBOR_OP_ECC_SIGN,
        TBOR_OP_RSA_SIGN,
        TBOR_OP_MLDSA_SIGN,
        TBOR_OP_MLKEM_DECAPSULATE,
        TBOR_OP_GET_PUBLIC_KEY,
        TBOR_OP_SESSION_CLOSE,
    ];

    assert_session_usable(&ctx, session_id, 0, "baseline");

    // Deliberately avoid successful commands between
    // malformed requests.
    for _ in 0..REJECTION_ROUNDS {
        for &opcode in &opcodes {
            assert_malformed_request_rejected(&ctx, session_id, opcode, MAX_TOC_ENTRIES);

            assert_malformed_request_rejected(&ctx, session_id, opcode, 1);
        }
    }

    assert_session_usable(&ctx, session_id, 1, "after consecutive malformed requests");

    assert_session_usable(&ctx, session_id, 2, "second recovery request");
}

/// A rejected SessionClose request must not close or
/// invalidate the session.
#[test(api_rev_at_least(1, 1))]
fn malformed_requests_session_close_preserves_session() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let session_id = session.session_id;

    assert_session_usable(&ctx, session_id, 0, "baseline");

    for round in 0..REJECTION_ROUNDS {
        for toc_entries in [1, MAX_TOC_ENTRIES - 1, MAX_TOC_ENTRIES] {
            assert_malformed_request_rejected(&ctx, session_id, TBOR_OP_SESSION_CLOSE, toc_entries);

            assert_session_usable(
                &ctx,
                session_id,
                round + toc_entries,
                &format!(
                    "malformed SessionClose round {round}, \
                     TOC entries {toc_entries}"
                ),
            );
        }
    }
}

// -----------------------------------------------------------------------------
// Default PSK gate coverage
// -----------------------------------------------------------------------------

#[test(api_rev_at_least(1, 1))]
fn malformed_ecc_verify_is_rejected_by_default_psk_gate() {
    let ctx = TestCtx::new();
    let session = ctx
        .open_session(crate::commands::common::CO, SessionSuite::EcdhP384)
        .expect("open default-PSK CO session");
    let result = ctx.tbor(&TborEccVerifyReq {
        session_id: session.session_id(),
        hash_algo: HASH_ALGO_SHA256,
        masked_key: vec![0; ECC_VERIFY_MASKED_KEY_LEN],
        input: vec![0; ECC_VERIFY_INPUT_LEN],
    });

    match result {
        Err(DdiError::TborStatus(status)) => {
            assert_eq!(status, TborStatus::DefaultPskMustRotate)
        }
        other => panic!("expected default-PSK gate rejection, got {other:?}"),
    }
}

/// Repeated requests with different payload contents must
/// not bypass the default-PSK gate.
#[test(api_rev_at_least(1, 1))]
fn malformed_ecc_verify_default_psk_gate_remains_enforced() {
    let ctx = TestCtx::new();
    let session = ctx
        .open_session(crate::commands::common::CO, SessionSuite::EcdhP384)
        .expect("open default-PSK CO session");

    for fill in [0, 1, u8::MAX] {
        let result = ctx.tbor(&TborEccVerifyReq {
            session_id: session.session_id(),
            hash_algo: HASH_ALGO_SHA256,
            masked_key: vec![fill; ECC_VERIFY_MASKED_KEY_LEN],
            input: vec![fill; ECC_VERIFY_INPUT_LEN],
        });

        match result {
            Err(DdiError::TborStatus(status)) => {
                assert_eq!(
                    status,
                    TborStatus::DefaultPskMustRotate,
                    "payload fill {fill:#04x}: incorrect rejection"
                );
            }
            other => panic!(
                "payload fill {fill:#04x}: expected default-PSK \
                 gate rejection, got {other:?}"
            ),
        }
    }
}
