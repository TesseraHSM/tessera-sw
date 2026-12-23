// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `PartFinal` handler gates that reject **before** the PTA cert-chain
//! walk.
//!
//! These tests supply an empty `certs` slice. That does not mean no
//! descriptor is sent — the harness still emits a single placeholder
//! [`CertDescriptor`], because the request schema requires one — it
//! means no OOB payload accompanies it. What isolates these tests from
//! the OOB transport is the *order* of the firmware's checks: every gate
//! below rejects before `validate_pta_chain` dereferences the OOB page,
//! so the placeholder is never followed. The tests that supply a real
//! chain live in [`super::chain_path`] and now run on hardware too, via
//! the driver's data-transfer ioctl.
//!
//! The reachable gates, in the order the firmware applies them
//! (`fw/core/lib/src/ddi/tbor/part_final.rs`):
//!
//! 1. `parse_request` — CO-only role gate, then the
//!    `prev_local_mk_backup` length check.
//! 2. `handle` — the `Initializing` lifecycle gate, then
//!    `SHA-384(part_policy) == policy_hash`.
//!
//! Only after those does `validate_pta_chain` touch the OOB page, so
//! everything above is testable on silicon.

use test_with_tracing::test;
use tsra_ddi_interface::DdiError;
use tsra_ddi_tbor_test_harness::assertions::assert_fw_rejects;
use tsra_ddi_tbor_types::tbor_int::U16;
use tsra_ddi_tbor_types::CertDescriptor;
use tsra_ddi_tbor_types::TborPartFinalReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::LOCAL_MK_BACKUP_LEN;
use tsra_ddi_tbor_types::PART_POLICY_MAX_LEN;

use super::*;
use crate::commands::part_info::PART_STATE_ENABLED;
use crate::commands::part_init::perturb_policy_info;

/// Keep the seed, policy and certificates together across retries and restores.
struct FinalCase {
    ctx: TestCtx,
    session: SessionHandshake,
    seed: [u8; MACH_SEED_LEN],
    policy: Vec<u8>,
    chain: PtaChain,
}

impl FinalCase {
    fn new() -> Self {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let pota = CaKey::generate();
        let seed = mach_seed();
        let policy = part_policy_with_pota(&pota.raw_pub());
        let chain = issue_pta_chain(&ctx, &session, &pota, &seed, &policy);
        assert_part_state(
            &read_part_info(&ctx),
            PART_STATE_INITIALIZING,
            "after PartInit",
        );
        Self {
            ctx,
            session,
            seed,
            policy,
            chain,
        }
    }

    /// Mint a genuine backup and release the first device lock before
    /// opening the restore target. Leave that target in Enabled.
    fn restore_target() -> (Self, Vec<u8>) {
        let (seed, policy, chain, backup) = {
            let first = Self::new();
            let backup = first.finish(&[]);
            (first.seed, first.policy, first.chain, backup)
        };
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        assert_part_state(&read_part_info(&ctx), PART_STATE_ENABLED, "before restore");
        (
            Self {
                ctx,
                session,
                seed,
                policy,
                chain,
            },
            backup,
        )
    }

    fn init_restore(&self) {
        self.ctx
            .part_init(&self.session, &self.seed, &self.policy)
            .expect("PartInit with the original seed and policy");
        assert_part_state(
            &read_part_info(&self.ctx),
            PART_STATE_INITIALIZING,
            "before restoring the backup",
        );
    }

    fn reopen_co(&mut self) {
        let before = read_part_info(&self.ctx);
        self.ctx
            .session_close(self.session.session_id)
            .expect("close CO");
        self.session = open_co_with(&self.ctx, &ROTATED_CO_PSK);
        assert_unchanged(&self.ctx, &before);
    }

    #[track_caller]
    fn reject(&self, policy: &[u8], backup: &[u8], expected: TborStatus) {
        let before = read_part_info(&self.ctx);
        let Err(err) = self
            .ctx
            .part_final(&self.session, policy, backup, &self.chain.der_items())
        else {
            panic!(
                "PartFinal unexpectedly accepted a {}-byte policy and {}-byte backup",
                policy.len(),
                backup.len()
            );
        };
        assert_fw_rejects(&err, expected);
        assert_unchanged(&self.ctx, &before);
    }

    #[track_caller]
    fn finish(&self, backup: &[u8]) -> Vec<u8> {
        let resp = self
            .ctx
            .part_final(&self.session, &self.policy, backup, &self.chain.der_items())
            .expect("PartFinal with the original policy and chain");
        assert_eq!(resp.local_mk_backup.len(), LOCAL_MK_BACKUP_LEN);
        assert_part_state(
            &read_part_info(&self.ctx),
            PART_STATE_INITIALIZED,
            "after PartFinal",
        );
        assert_pid_available(&self.ctx);
        resp.local_mk_backup
    }
}

#[track_caller]
fn assert_pid_available(ctx: &TestCtx) {
    let info = ctx
        .tbor(&TborGetCertChainInfoReq::new(2))
        .expect("slot 2 PID metadata");
    assert_eq!(info.num_certs, 1, "expected one PID certificate in slot 2");
}

/// Compare the full PartInfo snapshot, including identity, lifecycle,
/// generation and SD state. Keep the identity bytes out of failure logs.
#[track_caller]
fn assert_unchanged(ctx: &TestCtx, before: &TborPartInfoResp) {
    let after = read_part_info(ctx);
    assert_eq!(after.part_state, before.part_state, "lifecycle changed");
    assert!(after == *before, "partition metadata changed");
    if before.part_state == PART_STATE_INITIALIZED {
        assert_pid_available(ctx);
    } else {
        ctx.expect_fw_reject(&TborGetCertChainInfoReq::new(2), TborStatus::InvalidArg);
    }
}

#[track_caller]
fn assert_bad_prev_backup_len(backup: &[u8]) {
    assert!((1..LOCAL_MK_BACKUP_LEN).contains(&backup.len()));
    let part = FinalCase::new();
    part.reject(&part.policy, backup, TborStatus::InvalidArg);
    part.finish(&[]);
}

/// Reject a backup one byte shorter than the required envelope.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_bad_prev_backup_len() {
    assert_bad_prev_backup_len(&[0u8; LOCAL_MK_BACKUP_LEN - 1]);
}

/// Reject the smallest nonempty backup.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_one_byte_prev_backup() {
    assert_bad_prev_backup_len(&[0u8; 1]);
}

/// Reject a backup truncated to half the required length.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_half_length_prev_backup() {
    assert_bad_prev_backup_len(&[0u8; LOCAL_MK_BACKUP_LEN / 2]);
}

/// Reject a backup one byte over the schema limit.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_oversized_prev_backup() {
    let part = FinalCase::new();
    part.reject(
        &part.policy,
        &[0u8; LOCAL_MK_BACKUP_LEN + 1],
        TborStatus::TborInvalidFixedLength,
    );
    part.finish(&[]);
}

/// Retry the same valid chain without a backup after PartInit.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_before_part_init_without_backup() {
    let (part, _) = FinalCase::restore_target();
    part.reject(&part.policy, &[], TborStatus::InvalidArg);
    part.init_restore();
    part.finish(&[]);
}

/// Reject a size-correct placeholder before PartInit, then restore the genuine backup.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_before_part_init_with_backup() {
    let (part, backup) = FinalCase::restore_target();
    part.reject(
        &part.policy,
        &[0u8; LOCAL_MK_BACKUP_LEN],
        TborStatus::InvalidArg,
    );
    part.init_restore();
    part.finish(&backup);
}

/// Retry the identical request after PartInit binds the policy and PTA key.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_restore_before_part_init_then_retry() {
    let (part, backup) = FinalCase::restore_target();
    part.reject(&part.policy, &backup, TborStatus::InvalidArg);
    part.init_restore();
    part.finish(&backup);
}

/// A new CO session must still observe the completed transition. The
/// backup returned by the first call cannot finalize this partition again.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_second_finalize_with_returned_backup() {
    let mut part = FinalCase::new();
    let backup = part.finish(&[]);
    part.reopen_co();
    part.reject(&part.policy, &backup, TborStatus::InvalidArg);
}

/// Cross the 255/256 boundary and alternate between schema and handler
/// errors on one session. Restore the untouched envelope at the end.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_mixed_backup_lengths_then_restore() {
    let (part, backup) = FinalCase::restore_target();
    part.init_restore();
    assert!(
        backup.len() > 256,
        "both 255 and 256 bytes must be shorter than a full backup"
    );
    let mut oversized = backup.clone();
    oversized.push(0);
    part.reject(&part.policy, &backup[..255], TborStatus::InvalidArg);
    part.reject(&part.policy, &oversized, TborStatus::TborInvalidFixedLength);
    part.reject(&part.policy, &backup[..256], TborStatus::InvalidArg);
    part.reject(
        &part.policy,
        &backup[..LOCAL_MK_BACKUP_LEN - 1],
        TborStatus::InvalidArg,
    );
    part.finish(&backup);
}

/// A complete backup with a single changed byte must reach authentication.
/// The original backup must still be accepted on that session.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_changed_backup_then_restore_original() {
    let (part, backup) = FinalCase::restore_target();
    part.init_restore();
    let mut changed = backup.clone();
    changed[LOCAL_MK_BACKUP_LEN - 1] ^= 1;
    part.reject(
        &part.policy,
        &changed,
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
    part.finish(&backup);
}

/// An interrupted restore must be resumable without a second PartInit.
#[test(api_rev_at_least(1, 1))]
fn part_final_restore_after_short_backup_and_co_reopen() {
    let (mut part, backup) = FinalCase::restore_target();
    part.init_restore();
    part.reject(
        &part.policy,
        &backup[..LOCAL_MK_BACKUP_LEN - 1],
        TborStatus::InvalidArg,
    );
    part.reopen_co();
    part.finish(&backup);
}

/// Keep both anchors and the entire backup intact. Only the policy's
/// optional info value differs from what PartInit bound.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_changed_policy_info_on_restore() {
    let (part, backup) = FinalCase::restore_target();
    part.init_restore();
    let changed = perturb_policy_info(&part.policy);
    part.reject(&changed, &backup, TborStatus::InvalidArg);
    part.finish(&backup);
}

/// An empty policy cannot stand in for the policy supplied to PartInit.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_empty_policy_then_retry() {
    let part = FinalCase::new();
    part.reject(&[], &[], TborStatus::InvalidArg);
    part.finish(&[]);
}

/// At the wire limit the padded policy reaches firmware validation.
/// One extra byte must be rejected separately by the harness and codec.
#[test(api_rev_at_least(1, 1))]
fn part_final_reject_policy_at_and_above_limit() {
    let part = FinalCase::new();
    let mut policy = part.policy.clone();
    assert!(
        policy.len() < PART_POLICY_MAX_LEN,
        "the fixture policy must leave room for padding"
    );
    policy.resize(PART_POLICY_MAX_LEN, 0);
    part.reject(&policy, &[], TborStatus::InvalidArg);

    policy.push(0);
    let before = read_part_info(&part.ctx);
    let result = part
        .ctx
        .part_final(&part.session, &policy, &[], &part.chain.der_items());
    assert!(
        matches!(result, Err(DdiError::InvalidParameter)),
        "expected host InvalidParameter"
    );
    assert_unchanged(&part.ctx, &before);

    // Keep the same certificates and exercise the firmware limit directly.
    let certs = part.chain.der_items();
    let req = TborPartFinalReq {
        session_id: part.session.session_id,
        part_policy: policy,
        cert_descriptors: certs
            .iter()
            .enumerate()
            .map(|(index, cert)| CertDescriptor {
                index: u8::try_from(index).expect("certificate index"),
                length: U16::new(u16::try_from(cert.len()).expect("certificate length")),
            })
            .collect(),
        prev_local_mk_backup: Vec::new(),
    };
    let Err(err) = part.ctx.tbor_oob(&req, &certs) else {
        panic!("firmware accepted oversized PartFinal policy");
    };
    assert_fw_rejects(&err, TborStatus::TborInvalidFixedLength);
    assert_unchanged(&part.ctx, &before);
    part.finish(&[]);
}
