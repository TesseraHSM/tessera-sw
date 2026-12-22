// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `mach_seed_envelope` AEAD-GCM rejects.
//!
//! Each test rotates the CO PSK out of the default for its own session
//! (so the default-PSK gate doesn't fire first); both reject the
//! envelope BEFORE any partition-state mutation so they leave the
//! partition in `Enabled`.  Cross-test isolation is provided by
//! [`TestCtx::new`].

const ENVELOPE_HEADER_LEN: usize = tsra_crypto::aead_envelope::HEADER_LEN;
const ENVELOPE_IV_LEN: usize = 16;
const ENVELOPE_NONCE_LEN: usize = 12;
const PART_INIT_AAD_LEN: usize = 32;
const ENVELOPE_CIPHERTEXT_LEN: usize = MACH_SEED_LEN;
const ENVELOPE_TAG_LEN: usize = 16;
const ENVELOPE_MAGIC_OFFSET: usize = 0;
const ENVELOPE_MAGIC_LEN: usize = 4;
const ENVELOPE_ALG_OFFSET: usize = 4;
const ENVELOPE_RESERVED_OFFSET: usize = 5;

const MACH_SEED_ENVELOPE_LEN: usize = ENVELOPE_HEADER_LEN
    + ENVELOPE_IV_LEN
    + PART_INIT_AAD_LEN
    + ENVELOPE_CIPHERTEXT_LEN
    + ENVELOPE_TAG_LEN;

use test_with_tracing::test;
use tsra_crypto::aead_envelope;
use tsra_ddi_interface::DdiError;
use tsra_ddi_tbor_codec::EncodeError;
use tsra_ddi_tbor_codec::RequestView;
use tsra_ddi_tbor_codec::TocEntry;
use tsra_ddi_tbor_codec::REQ_HEADER_LEN;
use tsra_ddi_tbor_codec::TOC_ENTRY_LEN;
use tsra_ddi_tbor_test_harness::assertions::assert_fw_rejects;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::build_part_init_mach_seed_aad;
use tsra_ddi_tbor_test_harness::encrypt_mach_seed_envelope;
use tsra_ddi_tbor_test_harness::SessionGuard;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborPartInitReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::MACH_SEED_LEN;
use tsra_ddi_tbor_types::PART_INIT_MACH_SEED_AAD_LABEL;
use tsra_ddi_tbor_types::TBOR_OP_PART_INIT;
use x509::X509Csr;
use x509::X509CsrOp;

use super::build_envelope;
use super::known_good_part_policy;
use super::mach_seed;
use crate::commands::part_info::assert_part_state;
use crate::commands::part_info::PART_STATE_ENABLED;
use crate::commands::part_info::PART_STATE_INITIALIZING;

fn make_part_init_req(session_id: u16, mach_seed_envelope: Vec<u8>) -> TborPartInitReq {
    TborPartInitReq {
        session_id,
        mach_seed_envelope,
        part_policy: known_good_part_policy(),
    }
}

/// Identify the failing iteration without printing an unexpected PartInit response.
#[track_caller]
fn expect_case_rejected(
    ctx: &TestCtx,
    req: &TborPartInitReq,
    expected: TborStatus,
    case: std::fmt::Arguments<'_>,
) {
    let Err(err) = ctx.tbor(req) else {
        panic!("PartInit unexpectedly accepted {case}");
    };
    assert_fw_rejects(&err, expected);
}

/// A successful retry must advance the lifecycle and return usable PTA evidence.
#[track_caller]
fn assert_recovered(ctx: &TestCtx, valid: &TborPartInitReq) {
    let resp = ctx.tbor(valid).expect("valid PartInit after rejection");
    assert_part_state(ctx, PART_STATE_INITIALIZING, false);
    let csr = X509Csr::from_der(&resp.pta_csr).expect("parse recovered PTA CSR");
    assert!(
        csr.verify().expect("verify recovered PTA CSR"),
        "invalid CSR signature"
    );
    assert!(
        !resp.pta_report.is_empty(),
        "missing PTA report after retry"
    );
}

/// Bit-flip the ciphertext of a valid `mach_seed_envelope`.  AEAD-GCM
/// tag verification must fail before any plaintext is exposed, and
/// the handler surfaces [`TborStatus::AeadEnvelopeAuthFailed`].
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_tampered() {
    let ctx = TestCtx::new();

    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let seed = mach_seed();
    let mut envelope =
        encrypt_mach_seed_envelope(&session, &seed).expect("seal mach_seed envelope");
    // Envelope layout matches `psk_change`'s ciphertext-tamper test:
    // HEADER(8) ‖ IV(16) ‖ AAD(32) ‖ CT(32) ‖ TAG(16).
    assert_eq!(
        envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected mach_seed envelope length"
    );
    let ciphertext_start = ENVELOPE_HEADER_LEN + ENVELOPE_IV_LEN + PART_INIT_AAD_LEN;
    let target = ciphertext_start + ENVELOPE_CIPHERTEXT_LEN / 2;
    envelope[target] ^= 0x01;

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Encrypt a `mach_seed` envelope under session A's `param_key` and
/// ship it through session B (with B's session id in the request).
/// FW uses B's `param_key` for AEAD-GCM verification, so the tag
/// mismatches and the handler surfaces
/// [`TborStatus::AeadEnvelopeAuthFailed`]. Mirrors the equivalent
/// `psk_change_envelope_from_other_session` test.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_from_other_session() {
    let ctx = TestCtx::new();

    // Session A: rotated CO (clears default-PSK gate). Close it
    // immediately — the host still owns a copy of A's `param_key`
    // in the returned handshake, which is the only thing the test
    // needs. Closing also frees A's slot so opening session B
    // doesn't trip `VaultSessionLimitReached` (the FW caps
    // concurrent CO + Authenticated sessions tighter than CU
    // PlainText, so the equivalent two-CU pattern used by
    // `psk_change_envelope_from_other_session` can't be reused
    // here verbatim).
    let session_a = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let param_key_a = session_a.param_key.clone();
    ctx.session_close(session_a.session_id)
        .expect("close session A before opening B");

    // Session B: a fresh rotated-CO session. FW assigns its own
    // `param_key`, distinct from A's snapshot.
    let session_b = super::open_co_with(&ctx, &ROTATED_CO_PSK);

    // AAD encodes session B's id (so the AAD-vs-request constant-time
    // compare path doesn't fire first), but seal under A's param_key.
    let aad_for_b = build_part_init_mach_seed_aad(session_b.session_id);
    let envelope = build_envelope(&param_key_a, &aad_for_b, &mach_seed());

    let req = make_part_init_req(session_b.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// AAD bytes of arbitrary but valid AEAD granularity (64 bytes —
/// double the canonical [`PART_INIT_AAD_LEN`] of 32).  A
/// 64-byte AAD inflates the envelope past the fixed
/// [`MACH_SEED_ENVELOPE_LEN`] (104 B), so the FW schema's fixed-length
/// check rejects it at decode with
/// [`TborStatus::TborInvalidFixedLength`] before any AEAD work.
#[test(api_rev_at_least(1, 1))]
fn part_init_wrong_aad_length() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let long_aad = vec![0u8; 64];
    let envelope = build_envelope(&session.param_key, &long_aad, &mach_seed());

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::TborInvalidFixedLength);
}

/// `mach_seed` plaintext length ≠ [`MACH_SEED_LEN`] (32) yields a wrong
/// *envelope* length (ciphertext tracks plaintext for GCM), so the FW
/// schema's fixed [`MACH_SEED_ENVELOPE_LEN`] (104 B) rejects both at
/// decode with [`TborStatus::TborInvalidFixedLength`]. Loop over
/// `MACH_SEED_LEN ± 1` to cover the shortest excursions on either side
/// of the canonical length. Mirrors
/// `psk_change_wrong_plaintext_length`.
#[test(api_rev_at_least(1, 1))]
fn part_init_wrong_mach_seed_length() {
    let ctx = TestCtx::new();
    // Hoist bootstrap out of the loop: PartInit's length check rejects
    // before any partition-state mutation, so the same rotated-CO
    // session can drive both iterations.
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let aad = build_part_init_mach_seed_aad(session.session_id);

    for len in [MACH_SEED_LEN - 1, MACH_SEED_LEN + 1] {
        let bogus_seed = vec![0xCDu8; len];
        let envelope = build_envelope(&session.param_key, &aad, &bogus_seed);

        let req = make_part_init_req(session.session_id, envelope);

        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::TborInvalidFixedLength,
            format_args!("a {len}-byte machine seed"),
        );
    }
}

/// Build a `mach_seed_envelope` whose AAD encodes a different session
/// id than the request carries.  AEAD-GCM tag verifies (the FW
/// recomputes the tag over *these* AAD bytes), but the FW then
/// constant-compares the AAD against
/// `build_part_init_mach_seed_aad(req.session_id)` and rejects with
/// [`TborStatus::AeadEnvelopeAuthFailed`].
#[test(api_rev_at_least(1, 1))]
fn part_init_wrong_session_id_in_aad() {
    let ctx = TestCtx::new();

    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let bogus_aad = build_part_init_mach_seed_aad(session.session_id ^ 0x1234);
    let envelope = build_envelope(&session.param_key, &bogus_aad, &mach_seed());

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Bit-flip the IV while keeping the ciphertext, AAD, and tag unchanged.
///
/// GCM authenticates the IV indirectly through tag generation. Firmware
/// decrypts using the modified IV, so authentication must fail before the
/// `mach_seed` plaintext is accepted.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_iv_tampered() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    // Envelope:
    // HEADER(8) ‖ IV(16) ‖ AAD(32) ‖ CT(32) ‖ TAG(16)
    assert_eq!(
        envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected mach_seed envelope length"
    );
    let iv_index = ENVELOPE_HEADER_LEN;
    envelope[iv_index] ^= 0x01;

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Bit-flip the authenticated AAD while leaving the request's session id
/// unchanged.
///
/// The stored GCM tag was calculated over the original AAD, so authentication
/// must fail before firmware reaches the explicit AAD-versus-request-session
/// comparison.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_aad_tampered() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    // Envelope:
    // HEADER(8) ‖ IV(16) ‖ AAD(32) ‖ CT(32) ‖ TAG(16)
    assert_eq!(
        envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected mach_seed envelope length"
    );
    let aad_index = ENVELOPE_HEADER_LEN + ENVELOPE_IV_LEN;
    envelope[aad_index] ^= 0x01;

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Bit-flip the authentication tag of an otherwise valid envelope.
///
/// This directly covers the tag-verification failure path independently from
/// IV, AAD, and ciphertext corruption.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_tag_tampered() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    let tag_index = envelope
        .len()
        .checked_sub(1)
        .expect("valid envelope contains an authentication tag");
    envelope[tag_index] ^= 0x80;

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Explicitly exercise both sides of the fixed envelope-length boundary.
///
/// Removing or appending one byte must be rejected by TBOR fixed-length
/// validation before AEAD parsing or partition-state mutation.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_wrong_fixed_length() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let valid_envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(valid_envelope.len(), MACH_SEED_ENVELOPE_LEN);
    for len in [MACH_SEED_ENVELOPE_LEN - 1, MACH_SEED_ENVELOPE_LEN + 1] {
        let mut envelope = valid_envelope.clone();
        envelope.resize(len, 0);
        let req = make_part_init_req(session.session_id, envelope);
        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::TborInvalidFixedLength,
            format_args!("a {len}-byte envelope"),
        );
    }
}

/// The same rejection must leave the partition metadata unchanged on both attempts.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_rejection_is_repeatable() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    // Corrupt the final tag byte.
    let last = envelope
        .len()
        .checked_sub(1)
        .expect("valid envelope is nonempty");
    envelope[last] ^= 0x01;

    let req = make_part_init_req(session.session_id, envelope);

    let info = || ctx.tbor(&TborPartInfoReq::new()).expect("read PartInfo");
    let before = info();
    assert_eq!(before.part_state, PART_STATE_ENABLED);
    for attempt in 1..=2 {
        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::AeadEnvelopeAuthFailed,
            format_args!("the modified envelope on attempt {attempt}"),
        );
        assert!(info() == before, "PartInfo changed on attempt {attempt}");
    }
}

/// Verify that the nonce, AAD, ciphertext, and tag are authenticated.
///
/// Envelope layout:
/// HEADER(8) ‖ IV(16) ‖ AAD(32) ‖ CT(32) ‖ TAG(16)
///
/// Separate tests cover header decoding errors.
/// The stored IV's four-byte suffix is ignored, not authenticated.
#[test(api_rev_at_least(1, 1))]
fn part_init_every_authenticated_envelope_byte_tampered() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let valid_envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(
        valid_envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected mach_seed envelope length"
    );

    for index in ENVELOPE_HEADER_LEN..valid_envelope.len() {
        if (ENVELOPE_HEADER_LEN + ENVELOPE_NONCE_LEN..ENVELOPE_HEADER_LEN + ENVELOPE_IV_LEN)
            .contains(&index)
        {
            continue;
        }
        let mut tampered_envelope = valid_envelope.clone();
        tampered_envelope[index] ^= 0x01;

        let req = make_part_init_req(session.session_id, tampered_envelope);

        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::AeadEnvelopeAuthFailed,
            format_args!("a change to envelope byte {index}"),
        );
    }
}

/// Exercise a broader set of invalid envelope lengths.
///
/// This covers empty, very short, header-only, one-byte-short,
/// one-byte-long, and substantially oversized envelopes.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_invalid_length_matrix() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let valid_envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    let valid_len = valid_envelope.len();
    assert_eq!(valid_len, MACH_SEED_ENVELOPE_LEN);

    let mut invalid_lengths = vec![
        0,
        1,
        ENVELOPE_HEADER_LEN - 1,
        ENVELOPE_HEADER_LEN,
        valid_len / 2,
        valid_len - 1,
        valid_len + 1,
        valid_len + 16,
    ];
    // The codec's maximum can coincide with the valid size or another case.
    let max_len = tsra_ddi_tbor_types::MACH_SEED_ENVELOPE_MAX_LEN;
    if max_len != valid_len && !invalid_lengths.contains(&max_len) {
        invalid_lengths.push(max_len);
    }

    for invalid_len in invalid_lengths {
        assert_ne!(
            invalid_len, valid_len,
            "test matrix must not contain the valid envelope length"
        );

        let mut envelope = valid_envelope.clone();
        envelope.resize(invalid_len, 0xA5);

        let req = make_part_init_req(session.session_id, envelope);

        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::TborInvalidFixedLength,
            format_args!("a {invalid_len}-byte envelope"),
        );
    }
}

/// Check each of the eight bit positions in the final tag byte.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_each_tag_bit_tampered() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let valid_envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    let tag_byte_index = valid_envelope
        .len()
        .checked_sub(1)
        .expect("valid envelope must contain a tag");

    for bit in 0..8 {
        let mut envelope = valid_envelope.clone();
        envelope[tag_byte_index] ^= 1u8 << bit;

        let req = make_part_init_req(session.session_id, envelope);

        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::AeadEnvelopeAuthFailed,
            format_args!("a change to tag bit {bit}"),
        );
    }
}

/// Verify that AEAD rejection remains stable when different malformed
/// envelopes are sent consecutively through the same session.
///
/// This is slightly broader than submitting the exact same request twice:
/// each rejection must leave both the partition and session usable for the
/// next independently malformed request.
#[test(api_rev_at_least(1, 1))]
fn part_init_multiple_distinct_envelope_rejections_are_isolated() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let valid_envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(
        valid_envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected mach_seed envelope length"
    );

    let ciphertext_index = ENVELOPE_HEADER_LEN + ENVELOPE_IV_LEN + PART_INIT_AAD_LEN;
    let tag_index = valid_envelope
        .len()
        .checked_sub(1)
        .expect("valid envelope contains a tag");

    let mutations = [
        ("iv", ENVELOPE_HEADER_LEN),
        ("aad", ENVELOPE_HEADER_LEN + ENVELOPE_IV_LEN),
        ("ciphertext", ciphertext_index),
        ("tag", tag_index),
    ];

    for (component, index) in mutations {
        let mut envelope = valid_envelope.clone();
        envelope[index] ^= 0x01;

        let req = make_part_init_req(session.session_id, envelope);

        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::AeadEnvelopeAuthFailed,
            format_args!("a change to the {component}"),
        );
        assert_part_state(&ctx, PART_STATE_ENABLED, false);
    }
}

/// Verify that rejecting a malformed envelope leaves the partition and
/// session usable for a subsequent valid PartInit request.
///
/// This is stronger than submitting two malformed requests: the second
/// request must complete the normal PartInit path successfully.
#[test(api_rev_at_least(1, 1))]
fn part_init_valid_request_succeeds_after_envelope_rejection() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let seed = mach_seed();

    let valid_envelope =
        encrypt_mach_seed_envelope(&session, &seed).expect("seal mach_seed envelope");

    // Keep the same policy and session for both requests.
    let valid_req = make_part_init_req(session.session_id, valid_envelope);
    let mut invalid_req = valid_req.clone();
    *invalid_req
        .mach_seed_envelope
        .last_mut()
        .expect("valid envelope contains a tag") ^= 0x01;

    ctx.expect_fw_reject(&invalid_req, TborStatus::AeadEnvelopeAuthFailed);
    assert_part_state(&ctx, PART_STATE_ENABLED, false);
    assert_recovered(&ctx, &valid_req);
}

/// Verify that representative failures from both validation stages leave
/// PartInit recoverable:
///
/// 1. TBOR fixed-length rejection.
/// 2. AEAD authentication rejection.
///
/// Each case uses its own TestCtx because the final valid request initializes
/// the partition.
#[test(api_rev_at_least(1, 1))]
fn part_init_recovers_after_each_envelope_rejection_stage() {
    enum RejectionCase {
        InvalidFixedLength,
        InvalidAuthentication,
    }

    for case in [
        RejectionCase::InvalidFixedLength,
        RejectionCase::InvalidAuthentication,
    ] {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

        let valid_envelope =
            encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

        let valid_req = make_part_init_req(session.session_id, valid_envelope);
        let mut invalid_req = valid_req.clone();
        let invalid_envelope = &mut invalid_req.mach_seed_envelope;

        let expected_status = match case {
            RejectionCase::InvalidFixedLength => {
                invalid_envelope
                    .pop()
                    .expect("valid envelope must be nonempty");
                TborStatus::TborInvalidFixedLength
            }
            RejectionCase::InvalidAuthentication => {
                let last = invalid_envelope
                    .len()
                    .checked_sub(1)
                    .expect("valid envelope contains a tag");
                invalid_envelope[last] ^= 0x01;
                TborStatus::AeadEnvelopeAuthFailed
            }
        };

        ctx.expect_fw_reject(&invalid_req, expected_status);
        assert_part_state(&ctx, PART_STATE_ENABLED, false);
        assert_recovered(&ctx, &valid_req);
    }
}

/// Close the authenticated CO session after constructing a valid
/// `mach_seed_envelope`, then submit the original PartInit request.
///
/// The envelope was valid when it was created, but its session no longer
/// exists. Firmware must reject the request rather than accepting an
/// envelope associated with a closed session.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_rejected_after_session_closed() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    let req = make_part_init_req(session.session_id, envelope);

    ctx.session_close(session.session_id)
        .expect("close session before PartInit");

    ctx.expect_session_reject(&req, TborStatus::SessionNotFound);
}

/// Submit the same valid PartInit request twice.
///
/// The first request establishes the PTA key. A second identical request
/// must return [`TborStatus::PtaKeyAlreadySet`] and leave the partition Initializing.
#[test(api_rev_at_least(1, 1))]
fn part_init_valid_envelope_cannot_be_replayed() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    let req = make_part_init_req(session.session_id, envelope);

    ctx.tbor(&req).expect("first PartInit must succeed");
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);
    ctx.expect_fw_reject(&req, TborStatus::PtaKeyAlreadySet);
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);
}

/// A rejection after reopening the CO session must leave PartInfo unchanged.
#[test(api_rev_at_least(1, 1))]
fn part_init_stale_envelope_rejected_after_session_reopen() {
    let ctx = TestCtx::new();

    let session_a = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let param_key_a = session_a.param_key.clone();

    ctx.session_close(session_a.session_id)
        .expect("close session A");

    let session_b = super::open_co_with(&ctx, &ROTATED_CO_PSK);

    // Use session B's id in the AAD so the explicit AAD/session-id check
    // cannot be the reason for rejection, but seal with session A's key.
    let aad_for_b = build_part_init_mach_seed_aad(session_b.session_id);
    let stale_envelope = build_envelope(&param_key_a, &aad_for_b, &mach_seed());

    let req = make_part_init_req(session_b.session_id, stale_envelope);

    let info = || ctx.tbor(&TborPartInfoReq::new()).expect("read PartInfo");
    let before = info();
    assert_eq!(before.part_state, PART_STATE_ENABLED);
    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
    assert!(info() == before, "PartInfo changed after rejection");
}

/// Authenticate and encrypt an all-zero machine seed of the correct length.
///
/// This test verifies the firmware-defined policy for machine-seed contents
/// independently from envelope length and AEAD authentication. The envelope
/// itself is structurally valid and correctly authenticated.
///
/// Firmware currently treats `mach_seed` as opaque input; an all-zero seed
/// should be accepted as long as the envelope authenticates correctly.
#[test(api_rev_at_least(1, 1))]
fn part_init_all_zero_mach_seed() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let aad = build_part_init_mach_seed_aad(session.session_id);
    let zero_seed = vec![0u8; MACH_SEED_LEN];

    let envelope = build_envelope(&session.param_key, &aad, &zero_seed);

    let req = make_part_init_req(session.session_id, envelope);

    ctx.tbor(&req)
        .expect("correctly authenticated all-zero mach_seed is accepted");
}

/// Reject an envelope whose four-byte format magic does not match
/// [`tsra_crypto::aead_envelope::FORMAT_TAG`].
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_wrong_magic_rejected() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(
        &envelope[ENVELOPE_MAGIC_OFFSET..ENVELOPE_MAGIC_OFFSET + ENVELOPE_MAGIC_LEN],
        tsra_crypto::aead_envelope::FORMAT_TAG,
        "unexpected envelope format tag"
    );

    envelope[ENVELOPE_MAGIC_OFFSET] ^= 0x01;

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Reject an envelope advertising an unsupported format version.
///
/// AEAD envelope v1 does not have a separate version byte. The version is
/// encoded by the four-byte `FORMAT_TAG`, so changing the tag represents an
/// unsupported envelope version.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_unsupported_version_rejected() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(
        &envelope[ENVELOPE_MAGIC_OFFSET..ENVELOPE_MAGIC_OFFSET + ENVELOPE_MAGIC_LEN],
        tsra_crypto::aead_envelope::FORMAT_TAG,
        "unexpected envelope format tag"
    );

    // Replace the final byte of the v1 format tag with a hypothetical
    // version-2 marker while preserving the four-byte header field.
    envelope[ENVELOPE_MAGIC_OFFSET + ENVELOPE_MAGIC_LEN - 1] = b'2';

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Reject an envelope whose algorithm discriminant is unsupported.
///
/// Version 1 supports only AES-256-GCM (`AeadAlg` discriminant `0x03`).
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_unsupported_algorithm_rejected() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(
        envelope[ENVELOPE_ALG_OFFSET], 0x03,
        "unexpected algorithm in valid AES-256-GCM envelope"
    );

    envelope[ENVELOPE_ALG_OFFSET] = 0xFF;

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Reject an envelope whose reserved header byte is nonzero.
///
/// The v1 envelope format requires the reserved byte to remain zero.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_nonzero_reserved_byte_rejected() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(
        envelope[ENVELOPE_RESERVED_OFFSET], 0,
        "valid v1 envelope must have a zero reserved byte"
    );

    envelope[ENVELOPE_RESERVED_OFFSET] = 0x01;

    let req = make_part_init_req(session.session_id, envelope);

    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
}

/// Verify that the envelope builder produces the canonical
/// PartInit envelope format.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_builder_canonical_format() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal mach_seed envelope");

    assert_eq!(
        envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected envelope length"
    );

    assert_eq!(
        &envelope[ENVELOPE_MAGIC_OFFSET..ENVELOPE_MAGIC_OFFSET + ENVELOPE_MAGIC_LEN],
        tsra_crypto::aead_envelope::FORMAT_TAG,
        "unexpected envelope format tag"
    );

    assert_eq!(
        envelope[ENVELOPE_ALG_OFFSET], 0x03,
        "unexpected envelope algorithm"
    );

    assert_eq!(
        envelope[ENVELOPE_RESERVED_OFFSET], 0,
        "unexpected reserved header value"
    );
}

/// A fixed session ID must produce identical AAD on repeated calls.
#[test(api_rev_at_least(1, 1))]
fn part_init_aad_builder_is_deterministic() {
    let session_id = 0x8123;
    let aad_first = build_part_init_mach_seed_aad(session_id);
    let aad_second = build_part_init_mach_seed_aad(session_id);

    assert_eq!(
        aad_first.len(),
        PART_INIT_AAD_LEN,
        "unexpected PartInit AAD length"
    );

    assert!(
        aad_first == aad_second,
        "AAD construction must be deterministic"
    );
}

/// Verify request construction with a synthetic session ID and envelope.
#[test(api_rev_at_least(1, 1))]
fn part_init_request_builder_preserves_fields() {
    let session_id = 0x8123;
    let envelope = vec![0xa5; MACH_SEED_ENVELOPE_LEN];
    let req = make_part_init_req(session_id, envelope.clone());
    assert_eq!(req.session_id, session_id);
    assert_eq!(req.mach_seed_envelope, envelope);
    assert!(!req.part_policy.is_empty(), "missing partition policy");
}

/// Verify successful PartInit using a synthetic machine seed
/// containing sequential byte values.
#[test(api_rev_at_least(1, 1))]
fn part_init_valid_incrementing_seed() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let seed: Vec<u8> = (0..MACH_SEED_LEN).map(|index| index as u8).collect();

    let aad = build_part_init_mach_seed_aad(session.session_id);

    let envelope = build_envelope(&session.param_key, &aad, &seed);

    assert_eq!(
        envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected envelope length"
    );

    let req = make_part_init_req(session.session_id, envelope);

    ctx.tbor(&req)
        .expect("PartInit with incrementing seed must succeed");
}

/// Verify successful PartInit using synthetic byte values
/// with their high bit set.
#[test(api_rev_at_least(1, 1))]
fn part_init_valid_high_bit_seed() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let seed: Vec<u8> = (0..MACH_SEED_LEN)
        .map(|index| 0x80u8 | (index as u8 & 0x7F))
        .collect();

    let aad = build_part_init_mach_seed_aad(session.session_id);

    let envelope = build_envelope(&session.param_key, &aad, &seed);

    let req = make_part_init_req(session.session_id, envelope);

    ctx.tbor(&req)
        .expect("PartInit with high-bit seed must succeed");
}

/// Verify successful PartInit using a synthetic machine seed
/// containing alternating byte values.
#[test(api_rev_at_least(1, 1))]
fn part_init_valid_alternating_seed() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let seed: Vec<u8> = (0..MACH_SEED_LEN)
        .map(|index| if index % 2 == 0 { 0xAA } else { 0x55 })
        .collect();

    let aad = build_part_init_mach_seed_aad(session.session_id);

    let envelope = build_envelope(&session.param_key, &aad, &seed);

    let req = make_part_init_req(session.session_id, envelope);

    ctx.tbor(&req)
        .expect("PartInit with alternating seed must succeed");
}

/// Verify that multiple fixed-length validation failures
/// do not prevent a subsequent correctly formed PartInit.
#[test(api_rev_at_least(1, 1))]
fn part_init_recovers_after_multiple_length_rejections() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let invalid_lengths = [0, MACH_SEED_ENVELOPE_LEN - 1, MACH_SEED_ENVELOPE_LEN + 1];

    for len in invalid_lengths {
        let req = make_part_init_req(session.session_id, vec![0u8; len]);

        expect_case_rejected(
            &ctx,
            &req,
            TborStatus::TborInvalidFixedLength,
            format_args!("a {len}-byte envelope"),
        );
    }

    // Generate a fresh, correctly formed request.
    let envelope =
        encrypt_mach_seed_envelope(&session, &mach_seed()).expect("seal fresh mach_seed envelope");

    let req = make_part_init_req(session.session_id, envelope);

    assert_recovered(&ctx, &req);
}

/// Verify that normal partition initialization succeeds
/// after closing and reopening an authenticated session.
#[test(api_rev_at_least(1, 1))]
fn part_init_valid_request_after_session_reopen() {
    let ctx = TestCtx::new();

    let session_a = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    ctx.session_close(session_a.session_id)
        .expect("close initial CO session");

    let session_b = super::open_co_with(&ctx, &ROTATED_CO_PSK);

    let envelope = encrypt_mach_seed_envelope(&session_b, &mach_seed())
        .expect("seal envelope for reopened session");

    assert_eq!(
        envelope.len(),
        MACH_SEED_ENVELOPE_LEN,
        "unexpected envelope length"
    );

    let req = make_part_init_req(session_b.session_id, envelope);

    ctx.tbor(&req)
        .expect("PartInit must succeed after session reopen");
}

/// Pin the complete v1 AAD independently of the builder, including all
/// thirteen reserved bytes and the carry between the two session-id bytes.
#[test(api_rev_at_least(1, 1))]
fn part_init_aad_session_boundaries_and_zero_padding() {
    for (id, wire_id) in [
        (0x0000, [0x00, 0x00]),
        (0x00ff, [0xff, 0x00]),
        (0x0100, [0x00, 0x01]),
        (0x8000, [0x00, 0x80]),
        (0xffff, [0xff, 0xff]),
    ] {
        let mut expected = [0u8; 32];
        expected[..17].copy_from_slice(b"part-init-seed-v1");
        expected[17..19].copy_from_slice(&wire_id);
        assert_eq!(build_part_init_mach_seed_aad(id), expected, "id {id:#06x}");
    }
}

#[track_caller]
fn assert_wire_fields(bytes: &[u8], req: &TborPartInitReq) {
    let view = RequestView::parse(bytes).expect("read PartInit request");
    assert_eq!(view.opcode(), TBOR_OP_PART_INIT);
    assert_eq!(view.api_rev(), (1, 1));
    assert_eq!(view.toc_count(), 3);
    assert_eq!(view.toc_entry(0), TocEntry::SessionId(req.session_id));
    assert_eq!(view.toc_entry(1), TocEntry::Buffer(&req.mach_seed_envelope));
    assert_eq!(view.toc_entry(2), TocEntry::Buffer(&req.part_policy));
}

/// Check what the encoder actually sends using synthetic bytes only.
#[test(api_rev_at_least(1, 1))]
fn part_init_request_wire_fields_round_trip() {
    let req = make_part_init_req(0x8123, vec![0xa5; MACH_SEED_ENVELOPE_LEN]);
    assert_eq!(req.session_ctrl(), SessionControlKind::InSession);
    assert_eq!(req.get_session_id(), Some(0x8123));

    let mut buf = [0u8; 1024];
    let bytes = req
        .encode_request(&mut buf, (1, 1))
        .expect("encode PartInit");
    assert_wire_fields(bytes, &req);
}

/// The session id is inline. Only the envelope and policy need data space.
#[test(api_rev_at_least(1, 1))]
fn part_init_request_exact_buffer_after_short_buffer() {
    let req = make_part_init_req(7, vec![0x5a; MACH_SEED_ENVELOPE_LEN]);
    let size = REQ_HEADER_LEN + 3 * TOC_ENTRY_LEN + MACH_SEED_ENVELOPE_LEN + req.part_policy.len();
    let mut buf = vec![0u8; size];
    assert_eq!(
        req.encode_request(&mut buf[..size - 1], (1, 1)),
        Err(EncodeError::BufferTooSmall)
    );
    let bytes = req.encode_request(&mut buf, (1, 1)).expect("exact fit");
    assert_eq!(bytes.len(), size);
    assert_wire_fields(bytes, &req);
}

fn rotated_co(ctx: &TestCtx) -> SessionGuard<'_> {
    SessionGuard::new(ctx, bootstrap_rotated_co(ctx, &ROTATED_CO_PSK))
}

/// Check the stored IV suffix, big-endian AAD length and authenticated
/// plaintext. Keep seed bytes out of failure diagnostics.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_round_trip_preserves_binary_seed() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let mut seed = mach_seed();
    seed[0] = 0;
    seed[MACH_SEED_LEN / 2] = 0xff;
    seed[MACH_SEED_LEN - 1] = 0;
    let mut envelope =
        encrypt_mach_seed_envelope(session.handshake(), &seed).expect("seal binary seed");
    assert_eq!(envelope.len(), MACH_SEED_ENVELOPE_LEN);
    assert_eq!(&envelope[6..8], &[0x00, 0x20]);
    let opened = aead_envelope::open(&session.handshake().param_key, &mut envelope)
        .expect("authenticate and open the test envelope");
    assert_eq!(opened.iv.len(), ENVELOPE_IV_LEN);
    assert_eq!(&opened.iv[ENVELOPE_NONCE_LEN..], &[0, 0, 0, 1]);
    assert_eq!(
        opened.aad,
        build_part_init_mach_seed_aad(session.session_id())
    );
    assert_eq!(opened.tag.len(), ENVELOPE_TAG_LEN);
    assert!(
        opened.payload == seed,
        "machine seed changed during round trip"
    );
}

/// Exercise the builder's own size check before any request is encoded.
#[test(api_rev_at_least(1, 1))]
fn part_init_envelope_builder_rejects_invalid_seed_lengths() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    for len in [0, MACH_SEED_LEN - 1, MACH_SEED_LEN + 1] {
        let result = encrypt_mach_seed_envelope(session.handshake(), &vec![0; len]);
        assert!(
            matches!(result, Err(DdiError::InvalidParameter)),
            "expected InvalidParameter for a {len}-byte seed"
        );
    }
}

/// The high-level PartInit helper also checks its input before dispatch.
#[test(api_rev_at_least(1, 1))]
fn part_init_helper_recovers_from_invalid_seed_lengths() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let policy = known_good_part_policy();
    for len in [0, MACH_SEED_LEN - 1, MACH_SEED_LEN + 1] {
        let result = ctx.part_init(session.handshake(), &vec![0; len], &policy);
        assert!(
            matches!(result, Err(DdiError::InvalidParameter)),
            "expected InvalidParameter for a {len}-byte seed"
        );
    }
    assert_part_state(&ctx, PART_STATE_ENABLED, false);
    ctx.part_init(session.handshake(), &mach_seed(), &policy)
        .expect("valid seed after host input errors");
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);
}

/// Verify the test fixture locally so a bad tag cannot accidentally satisfy
/// a test of PartInit's authenticated field checks. Open a copy because the
/// host decrypts in place.
#[track_caller]
fn assert_authenticated_fields_rejected(
    ctx: &TestCtx,
    session: &SessionGuard<'_>,
    aad: &[u8],
    payload: &[u8],
) {
    let key = &session.handshake().param_key;
    let envelope = build_envelope(key, aad, payload);
    assert_eq!(envelope.len(), MACH_SEED_ENVELOPE_LEN);
    let mut copy = envelope.clone();
    let opened = aead_envelope::open(key, &mut copy).expect("fixture must authenticate");
    assert_eq!(opened.aad, aad);
    assert!(opened.payload == payload, "fixture payload changed");

    let req = make_part_init_req(session.session_id(), envelope);
    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
    assert_part_state(ctx, PART_STATE_ENABLED, false);
}

/// Seal the changed label so this checks the PartInit domain binding.
#[test(api_rev_at_least(1, 1))]
fn part_init_rejects_authenticated_wrong_aad_label() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let mut aad = build_part_init_mach_seed_aad(session.session_id());
    aad[PART_INIT_MACH_SEED_AAD_LABEL.len() - 1] = b'2';
    assert_authenticated_fields_rejected(&ctx, &session, &aad, &mach_seed());
}

/// Check both ends of the reserved area without changing the session id.
#[test(api_rev_at_least(1, 1))]
fn part_init_rejects_authenticated_nonzero_aad_padding() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let canonical = build_part_init_mach_seed_aad(session.session_id());
    let padding_start = PART_INIT_MACH_SEED_AAD_LABEL.len() + size_of::<u16>();
    for index in [padding_start, PART_INIT_AAD_LEN - 1] {
        let mut aad = canonical;
        aad[index] = 1;
        assert_authenticated_fields_rejected(&ctx, &session, &aad, &mach_seed());
    }
}

/// Reject an invalid AAD/payload split at the correct total envelope length.
/// Both inner lengths change, so this case cannot identify which check fired.
#[test(api_rev_at_least(1, 1))]
fn part_init_rejects_wrong_payload_size_at_fixed_envelope_length() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let payload = [0x5a; PART_INIT_AAD_LEN + MACH_SEED_LEN];
    assert_authenticated_fields_rejected(&ctx, &session, &[], &payload);
}

/// Correct one field at a time on the same session. The full PartInfo
/// response must stay unchanged until the valid request commits.
#[test(api_rev_at_least(1, 1))]
fn part_init_mixed_rejections_preserve_part_info_until_valid_retry() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let info = || ctx.tbor(&TborPartInfoReq::new()).expect("read PartInfo");
    let before = info();
    assert_eq!(before.part_state, PART_STATE_ENABLED);

    let envelope =
        encrypt_mach_seed_envelope(session.handshake(), &mach_seed()).expect("seal retry fixture");
    let valid = make_part_init_req(session.session_id(), envelope);
    let mut req = valid.clone();
    req.part_policy = vec![0; 64];
    req.mach_seed_envelope[ENVELOPE_HEADER_LEN] ^= 1;
    let last = req.mach_seed_envelope.pop().expect("tag byte");

    ctx.expect_fw_reject(&req, TborStatus::TborInvalidFixedLength);
    assert!(info() == before, "PartInfo changed after length rejection");

    req.mach_seed_envelope.push(last);
    ctx.expect_fw_reject(&req, TborStatus::InvalidArg);
    assert!(info() == before, "PartInfo changed after policy rejection");

    req.part_policy.clone_from(&valid.part_policy);
    ctx.expect_fw_reject(&req, TborStatus::AeadEnvelopeAuthFailed);
    assert!(
        info() == before,
        "PartInfo changed after authentication rejection"
    );

    assert_recovered(&ctx, &valid);
}
