// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Security-domain policy tests for `PartInit`.
//!
//! The SATA / SAPOTA trust anchors are carried as thumbprints inside the
//! CBOR partition policy (keys 3 and 4).  The security-domain *local
//! masking keys* are deliberately NOT derived by `PartInit` — that is
//! deferred to `PartFinal` (which binds them to the POTA-endorsed PTA
//! cert chain).  These tests therefore assert that `PartInit` accepts
//! the SD anchors and that they are bound into the derived PTA key
//! (the partition root is derived over the full policy bytes).

use test_with_tracing::test;
use tsra_crypto::DerEccPublicKey;
use tsra_crypto::EccCurve;
use tsra_crypto::HashAlgo;
use tsra_crypto::Hasher;
use tsra_ddi_tbor_test_harness::assertions::assert_fw_rejects;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::policy::CborWriter;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain_csr_subject;
use tsra_ddi_tbor_test_harness::x509_fixture::CaKey;
use tsra_ddi_tbor_test_harness::SessionGuard;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::TestPolicy;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::PolicyFlags;
use tsra_ddi_tbor_types::PolicyKey;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborSessionClosePlainReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::KEY_REPORT_DATA_LEN;
use tsra_ddi_tbor_types::MACH_SEED_LEN;
use tsra_ddi_tbor_types::PART_POLICY_MAX_LEN;
use tsra_ddi_tbor_types::POLICY_BACKUP_PART_ID_LEN;
use tsra_ddi_tbor_types::POLICY_INFO_MAX_LEN;
use tsra_ddi_tbor_types::POLICY_THUMBPRINT_LEN;
use tsra_ddi_tbor_types::POLICY_VERSION;
use x509::X509Csr;
use x509::X509CsrOp;

use super::known_good_part_policy;
use super::known_good_test_policy;
use super::mach_seed;
use super::FILLER_POTA_THUMBPRINT;
use super::FILLER_SATA_THUMBPRINT;
use crate::commands::key_report::verify_key_report;
use crate::commands::part_info::assert_part_state;
use crate::commands::part_info::PART_STATE_ENABLED;
use crate::commands::part_info::PART_STATE_INITIALIZED;
use crate::commands::part_info::PART_STATE_INITIALIZING;

const SAPOTA_TP: [u8; POLICY_THUMBPRINT_LEN] = [0x33; POLICY_THUMBPRINT_LEN];
const THUMBPRINT_POSITIONS: [usize; 3] = [0, POLICY_THUMBPRINT_LEN / 2, POLICY_THUMBPRINT_LEN - 1];

fn rotated_co(ctx: &TestCtx) -> SessionGuard<'_> {
    SessionGuard::new(ctx, bootstrap_rotated_co(ctx, &ROTATED_CO_PSK))
}

/// Rebuild the signed claim from the request per docs/tbor-ddi/commands/part_init.md.
/// SHA-384 covers the label, two-byte big-endian length and exact CBOR bytes.
fn expected_report_data(policy: &[u8]) -> [u8; KEY_REPORT_DATA_LEN] {
    let len = u16::try_from(policy.len()).expect("policy length fits u16");
    let mut input = b"TSRA-PTAReport-v1".to_vec();
    input.extend_from_slice(&len.to_be_bytes());
    input.extend_from_slice(policy);
    let digest = Hasher::hash_vec(&mut HashAlgo::sha384(), &input).expect("SHA-384");
    let mut data = [0; KEY_REPORT_DATA_LEN];
    data[..digest.len()].copy_from_slice(&digest);
    data
}

/// Verify both signatures and return the P-384 coordinates used for report verification.
#[track_caller]
fn init_and_verify(ctx: &TestCtx, seed: &[u8; MACH_SEED_LEN], policy: &[u8]) -> Vec<u8> {
    let session = rotated_co(ctx);
    let resp = ctx
        .part_init(session.handshake(), seed, policy)
        .expect("PartInit with SD policy must succeed");
    assert!(!resp.pta_csr.is_empty(), "PTACSR must be present");
    assert!(!resp.pta_report.is_empty(), "PTAReport must be present");
    let csr = X509Csr::from_der(&resp.pta_csr).expect("PTACSR parses");
    assert!(
        csr.verify().expect("verify PTACSR"),
        "invalid CSR signature"
    );
    let spki = csr.get_public_key_der().expect("CSR SPKI extracts");
    let key = DerEccPublicKey::from_der(&spki).expect("PTA SPKI decodes");
    assert_eq!(key.curve(), EccCurve::P384, "PTA must use P-384");

    // The shared report verifier expects each coordinate in device byte order.
    let point = [dev_rev(key.x()), dev_rev(key.y())].concat();
    verify_key_report(ctx, &resp.pta_report, &point, &expected_report_data(policy));
    session
        .close()
        .expect("close CO session after verification");
    point
}

/// Use one device handle and the same machine seed for both derivations.
#[track_caller]
fn assert_distinct_pta_keys(before: &[u8], after: &[u8]) {
    assert!(
        before != after,
        "the two policy fixtures encode identically"
    );
    let ctx = TestCtx::new();
    let seed = mach_seed();
    let original = init_and_verify(&ctx, &seed, before);
    ctx.erase().expect("erase between policy runs");
    let changed = init_and_verify(&ctx, &seed, after);
    assert!(
        original != changed,
        "the policy change must change the PTA key"
    );
}

/// Confirm that a single thumbprint edit changes exactly one encoded byte.
#[track_caller]
fn assert_one_byte_change(before: &[u8], after: &[u8], index: usize) {
    assert_eq!(
        before.len(),
        after.len(),
        "policy length changed at byte {index}"
    );
    let changed = before.iter().zip(after).filter(|(a, b)| a != b).count();
    assert_eq!(
        changed, 1,
        "expected one change for thumbprint byte {index}"
    );
}

/// A policy carrying a SAPOTA thumbprint alongside SATA is accepted.
#[test(api_rev_at_least(1, 1))]
fn part_init_with_sapota() {
    let policy = known_good_test_policy().with_sapota(SAPOTA_TP).encode();
    init_and_verify(&TestCtx::new(), &mach_seed(), &policy);
}

/// The SATA thumbprint is bound into PTA-key derivation: changing only
/// its last byte changes the PTA public key.
#[test(api_rev_at_least(1, 1))]
fn part_init_sata_thumbprint_changes_pta_key() {
    let base = known_good_test_policy();
    let mut other = base.clone();
    let index = POLICY_THUMBPRINT_LEN - 1;
    other.sata_spki_thumbprint[index] ^= 0x01;
    let original = base.encode();
    let changed = other.encode();
    assert_one_byte_change(&original, &changed, index);
    assert_distinct_pta_keys(&original, &changed);
}

/// The optional SAPOTA thumbprint is bound into PTA-key derivation:
/// adding it changes the PTA public key.
#[test(api_rev_at_least(1, 1))]
fn part_init_sapota_presence_changes_pta_key() {
    let base = known_good_test_policy();
    let with_sapota = base.clone().with_sapota(SAPOTA_TP);

    assert_distinct_pta_keys(&base.encode(), &with_sapota.encode());
}

/// Keep SAPOTA present in both policies so only its value can affect the key.
#[test(api_rev_at_least(1, 1))]
fn part_init_sapota_value_changes_pta_key() {
    let ctx = TestCtx::new();
    let seed = mach_seed();
    let base = known_good_test_policy().with_sapota(SAPOTA_TP);
    let original_policy = base.encode();
    let original = init_and_verify(&ctx, &seed, &original_policy);

    for index in THUMBPRINT_POSITIONS {
        let mut changed = SAPOTA_TP;
        changed[index] ^= 0x80;
        let policy = base.clone().with_sapota(changed).encode();
        assert_one_byte_change(&original_policy, &policy, index);
        ctx.erase().expect("erase before SAPOTA change");
        assert!(
            init_and_verify(&ctx, &seed, &policy) != original,
            "changing SAPOTA byte {index} must change the PTA key",
        );
    }
}

/// Adding SAPOTA must leave the required SATA thumbprint bound to the key.
#[test(api_rev_at_least(1, 1))]
fn part_init_sata_remains_bound_with_sapota() {
    let ctx = TestCtx::new();
    let seed = mach_seed();
    let base = known_good_test_policy().with_sapota(SAPOTA_TP);
    let original_policy = base.encode();
    let original = init_and_verify(&ctx, &seed, &original_policy);

    for index in THUMBPRINT_POSITIONS {
        let mut changed = base.clone();
        changed.sata_spki_thumbprint[index] ^= 0x01;
        let policy = changed.encode();
        assert_one_byte_change(&original_policy, &policy, index);
        ctx.erase().expect("erase before SATA change");
        assert!(
            init_and_verify(&ctx, &seed, &policy) != original,
            "changing SATA byte {index} must change the PTA key with SAPOTA present",
        );
    }
}

/// The same pair of thumbprints in opposite roles describes a different policy.
#[test(api_rev_at_least(1, 1))]
fn part_init_swapping_sata_and_sapota_changes_pta_key() {
    let base = known_good_test_policy().with_sapota(SAPOTA_TP);
    let mut swapped = base.clone().with_sapota(base.sata_spki_thumbprint);
    swapped.sata_spki_thumbprint = SAPOTA_TP;
    assert_distinct_pta_keys(&base.encode(), &swapped.encode());
}

/// A full-length zero thumbprint still encodes a present CBOR key 4.
#[test(api_rev_at_least(1, 1))]
fn part_init_zero_sapota_differs_from_omitted_sapota() {
    let base = known_good_test_policy();
    let explicit = base.clone().with_sapota([0; POLICY_THUMBPRINT_LEN]);
    assert_distinct_pta_keys(&base.encode(), &explicit.encode());
}

/// Keep both anchors fixed while changing only the trusted-SA flag.
#[test(api_rev_at_least(1, 1))]
fn part_init_trusted_sa_flag_changes_pta_key_with_sapota() {
    let base = known_good_test_policy()
        .with_sapota(SAPOTA_TP)
        .with_flags(0);
    let required = base.clone().with_flags(PolicyFlags::REQUIRE_TRUSTED_SA_KEY);
    assert_distinct_pta_keys(&base.encode(), &required.encode());
}

/// Omit the fixture's optional info field so SAPOTA is the only optional field.
#[test(api_rev_at_least(1, 1))]
fn part_init_report_binds_minimal_policy_with_sapota() {
    let policy = TestPolicy::new(FILLER_POTA_THUMBPRINT, FILLER_SATA_THUMBPRINT)
        .with_sapota(SAPOTA_TP)
        .encode();
    init_and_verify(&TestCtx::new(), &mach_seed(), &policy);
}

/// Exercise a nonzero high byte in the policy length covered by the report.
#[test(api_rev_at_least(1, 1))]
fn part_init_report_binds_sd_policy_longer_than_255_bytes() {
    let policy = TestPolicy::new(FILLER_POTA_THUMBPRINT, FILLER_SATA_THUMBPRINT)
        .with_sapota(SAPOTA_TP)
        .with_backup_part(
            [0x44; POLICY_BACKUP_PART_ID_LEN],
            [0x55; POLICY_THUMBPRINT_LEN],
        )
        .with_info(&[0xAB; POLICY_INFO_MAX_LEN])
        .with_data([0x66; POLICY_THUMBPRINT_LEN])
        .encode();
    assert!(
        (256..=PART_POLICY_MAX_LEN).contains(&policy.len()),
        "expected a 256..={PART_POLICY_MAX_LEN} byte policy, got {} bytes",
        policy.len()
    );
    init_and_verify(&TestCtx::new(), &mach_seed(), &policy);
}

/// A different policy between two identical runs must leave no residual state.
#[test(api_rev_at_least(1, 1))]
fn part_init_sapota_key_is_reproducible_across_policy_changes() {
    let ctx = TestCtx::new();
    let seed = mach_seed();
    let base = known_good_test_policy();
    let without_sapota = base.encode();
    let policy = base.with_sapota(SAPOTA_TP).encode();
    assert!(
        policy != without_sapota,
        "SAPOTA missing from encoded policy"
    );
    let original = init_and_verify(&ctx, &seed, &policy);
    ctx.erase().expect("erase before omitting SAPOTA");
    let without = init_and_verify(&ctx, &seed, &without_sapota);
    ctx.erase().expect("erase before restoring SAPOTA");
    let restored = init_and_verify(&ctx, &seed, &policy);
    assert!(
        original != without,
        "removing SAPOTA must change the PTA key"
    );
    assert!(
        original == restored,
        "restoring the policy must restore the PTA key"
    );
}

/// Closing the CO session leaves the partition initializing and outside the SD.
#[test(api_rev_at_least(1, 1))]
fn part_init_with_sapota_defers_sd_initialization() {
    let ctx = TestCtx::new();
    assert_part_state(&ctx, PART_STATE_ENABLED, false);
    let policy = known_good_test_policy().with_sapota(SAPOTA_TP).encode();
    let session = rotated_co(&ctx);
    ctx.part_init(session.handshake(), &mach_seed(), &policy)
        .expect("PartInit with both SD anchors");
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);
    session.close().expect("close CO session");
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);
    ctx.erase().expect("erase after PartInit");
    assert_part_state(&ctx, PART_STATE_ENABLED, false);
}

/// A SAPOTA entry alone cannot satisfy the required SATA field.
#[test(api_rev_at_least(1, 1))]
fn part_init_sapota_cannot_replace_required_sata() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let seed = mach_seed();
    let mut writer = CborWriter::new();
    writer
        .map(4)
        .uint(PolicyKey::Version as u64)
        .uint(POLICY_VERSION.into())
        .uint(PolicyKey::PotaSpkiThumbprint as u64)
        .bstr(&FILLER_POTA_THUMBPRINT)
        .uint(PolicyKey::SapotaSpkiThumbprint as u64)
        .bstr(&SAPOTA_TP)
        .uint(PolicyKey::Flags as u64)
        .uint(0);
    let info = || ctx.tbor(&TborPartInfoReq::new()).expect("read PartInfo");
    let before = info();
    assert_eq!(before.part_state, PART_STATE_ENABLED);
    let err = ctx
        .part_init(session.handshake(), &seed, &writer.finish())
        .expect_err("missing SATA must be rejected even with SAPOTA");
    assert_fw_rejects(&err, TborStatus::InvalidArg);
    assert!(info() == before, "PartInfo changed after missing SATA");
    assert_part_state(&ctx, PART_STATE_ENABLED, false);

    let valid = TestPolicy::new(FILLER_POTA_THUMBPRINT, FILLER_SATA_THUMBPRINT)
        .with_sapota(SAPOTA_TP)
        .with_flags(0)
        .encode();
    ctx.part_init(session.handshake(), &seed, &valid)
        .expect("adding SATA must allow a retry on the same session");
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);
}

/// Finalizing with the original policy and CSR proves a rejected second
/// initialization preserved both the committed policy and the PTA key.
#[test(api_rev_at_least(1, 1))]
fn part_init_rejected_sapota_change_preserves_original_policy() {
    let ctx = TestCtx::new();
    let session = rotated_co(&ctx);
    let seed = mach_seed();
    let pota = CaKey::generate();
    let base = TestPolicy::new(pota.spki_thumbprint(), FILLER_SATA_THUMBPRINT);
    let original = base.clone().with_sapota(SAPOTA_TP).encode();
    let init = ctx
        .part_init(session.handshake(), &seed, &original)
        .expect("first PartInit with SAPOTA");
    let mut changed = SAPOTA_TP;
    changed[0] ^= 1;
    let replacement = base.with_sapota(changed).encode();
    assert_one_byte_change(&original, &replacement, 0);
    let info = || ctx.tbor(&TborPartInfoReq::new()).expect("read PartInfo");
    let before = info();
    assert_eq!(before.part_state, PART_STATE_INITIALIZING);
    let err = ctx
        .part_init(session.handshake(), &seed, &replacement)
        .expect_err("a second PartInit cannot replace SAPOTA");
    assert_fw_rejects(&err, TborStatus::PtaKeyAlreadySet);
    assert!(
        info() == before,
        "PartInfo changed after rejected SAPOTA replacement"
    );
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);

    let chain = make_pta_chain_csr_subject(&pota, &init.pta_csr);
    ctx.part_final(session.handshake(), &original, &[], &chain.der_items())
        .expect("PartFinal with the original SD policy and PTA chain");
    assert_part_state(&ctx, PART_STATE_INITIALIZED, false);
}

/// After erase the old session is stale. Closing it frees the CO slot for a retry.
#[test(api_rev_at_least(1, 1))]
fn part_init_with_stale_session_after_erase_is_rejected() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let seed = mach_seed();
    let policy = known_good_part_policy();

    ctx.erase().expect("erase must succeed");

    let err = ctx
        .part_init(&session, &seed, &policy)
        .expect_err("PartInit with a session created before erase must be rejected");

    assert!(
        matches!(
            err,
            tsra_ddi_interface::DdiError::DdiStatus(
                tsra_ddi_mbor_types::DdiStatus::SessionNeedsRenegotiation
            )
        ),
        "{err:?}"
    );
    assert_part_state(&ctx, PART_STATE_ENABLED, false);

    // Erase leaves the slot in NeedsRenegotiation until it is closed or reopened.
    ctx.tbor(&TborSessionClosePlainReq {
        session_id: session.session_id,
    })
    .expect("close the stale CO session");
    init_and_verify(&ctx, &seed, &policy);
    assert_part_state(&ctx, PART_STATE_INITIALIZING, false);
}
