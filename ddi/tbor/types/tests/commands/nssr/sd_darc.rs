// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NSSR rows for the security-domain (SD) and DARC opcodes.
//!
//! The partition is provisioned under a backing-partition policy (peer
//! cloning allowed, DATA anchor set) and creates its security domain with
//! a self-backup before the reset; recovery then also replays the SD's
//! local backups (`SdRestoreLocalBackup`). Attestation evidence and the
//! PID chain are captured before the reset, under the pre-reset identity
//! key. TMKs are masked under the SD masking key, so DARC rows that use one
//! made before the reset also show the SD came back.

use tsra_crypto::EccCurve;
use tsra_crypto::EccPublicKey;
use tsra_crypto::ExportableKey;
use tsra_ddi_interface::DdiResult;
use tsra_ddi_tbor_test_harness::x509_fixture::make_chain;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain;
use tsra_ddi_tbor_test_harness::x509_fixture::CaKey;
use tsra_ddi_tbor_test_harness::x509_fixture::RAW_PUB_LEN;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::PolicyFlags;
use tsra_ddi_tbor_types::TborDarcKexKeyGenReq;
use tsra_ddi_tbor_types::TborDarcKeyUnwrapReq;
use tsra_ddi_tbor_types::TborDarcKeyUnwrapResp;
use tsra_ddi_tbor_types::TborDarcKeyWrapReq;
use tsra_ddi_tbor_types::TborDarcTmkExportReq;
use tsra_ddi_tbor_types::TborDarcTmkGenReq;
use tsra_ddi_tbor_types::TborDarcTmkImportReq;
use tsra_ddi_tbor_types::TborEccGenerateKeyReq;
use tsra_ddi_tbor_types::TborEccGenerateKeyResp;
use tsra_ddi_tbor_types::TborGetCertReq;
use tsra_ddi_tbor_types::TborKeyReportReq;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborSdCreateRemoteBackupResp;
use tsra_ddi_tbor_types::TborSdRestoreLocalBackupReq;
use tsra_ddi_tbor_types::TborSdRestorePeerBackupReq;
use tsra_ddi_tbor_types::TborSdRestoreRemoteBackupReq;
use tsra_ddi_tbor_types::TborSdSealingKeyGenReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::KEY_REPORT_DATA_LEN;
use tsra_ddi_tbor_types::KEY_SCOPE_LOCAL;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;
use tsra_ddi_tbor_types::KEY_USAGE_VERIFY;
use tsra_ddi_tbor_types::MASKED_SEALING_KEY_LEN;
use tsra_ddi_tbor_types::MASKED_TMK_LEN;
use tsra_ddi_tbor_types::POK_REMOTE_BACKUP_LEN;
use tsra_ddi_tbor_types::SD_MK_BACKUP_LEN;
use tsra_ddi_tbor_types::SEALED_TMK_LEN;

use super::assert_gated;
use super::assert_in_session_contract;
use super::expect_status;
use super::World;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SECURITY_DOMAIN;
use crate::commands::darc_tmk_export::descriptors;
use crate::commands::darc_tmk_export::kex_key;
use crate::commands::darc_tmk_export::masked_tmk;
use crate::commands::darc_tmk_export::KexKey;
use crate::commands::key_report::verify_key_report;
use crate::commands::part_info::assert_part_state;
use crate::commands::part_info::PART_STATE_INITIALIZED;
use crate::commands::sd_create_peer_backup::create_peer_req;
use crate::commands::sd_create_remote_backup::backing_test_policy;
use crate::commands::sd_create_remote_backup::backup_request;
use crate::commands::sd_create_remote_backup::build_evidence;
use crate::commands::sd_create_remote_backup::masked_key_and_report;
use crate::commands::sd_create_remote_backup::masked_key_report_and_pub;
use crate::commands::sd_create_remote_backup::ReceiverEvidence;
use crate::commands::sd_reseal_remote_backup::build_reseal_evidence;
use crate::commands::sd_reseal_remote_backup::reseal_request;

/// A partition provisioned as its own SD backing partition.
struct Sd {
    w: World,
    sata: CaKey,
    data: CaKey,
    /// Pre-reset partition identity public key (raw `X ‖ Y`).
    pid_pub: [u8; RAW_PUB_LEN],
    /// Local-scope SD sealing key: sender and receiver of the self-backups.
    seal: Vec<u8>,
    seal_pub: [u8; RAW_PUB_LEN],
    /// Evidence over `seal` under the pre-reset identity key.
    evidence: ReceiverEvidence,
}

impl Sd {
    fn provisioned() -> Self {
        let ctx = TestCtx::new();
        let info = ctx.tbor(&TborPartInfoReq::new()).expect("PartInfo");
        let mut pid_pub = [0u8; RAW_PUB_LEN];
        pid_pub.copy_from_slice(&info.pid_pub_key);
        let (sata, pota, data) = (CaKey::generate(), CaKey::generate(), CaKey::generate());
        let policy = backing_test_policy(
            &info.pid,
            &info.pid_pub_key,
            &sata.raw_pub(),
            &pota.raw_pub(),
        )
        .with_flags(PolicyFlags::ALLOW_PEER_CLONING)
        .with_data(data.spki_thumbprint())
        .encode();

        let w = World::provisioned(ctx, pota, policy);
        let (seal, report, seal_pub) = masked_key_report_and_pub(&w.ctx, w.sid());
        let evidence = build_evidence(&pid_pub, &seal_pub, &sata, &w.pota, &report);
        Self {
            w,
            sata,
            data,
            pid_pub,
            seal,
            seal_pub,
            evidence,
        }
    }

    /// Provisions the partition and creates its security domain.
    fn new() -> (Self, TborSdCreateRemoteBackupResp) {
        let mut sd = Self::provisioned();
        let created = create_sd(&sd.w.ctx, sd.w.sid(), &sd.evidence, &sd.w.policy)
            .expect("SdCreateRemoteBackup");
        sd.w.sd_backups = Some((
            created.pok_local_backup.to_vec(),
            created.sd_mk_backup.to_vec(),
        ));
        (sd, created)
    }

    fn sealing_key(&self) -> [u8; MASKED_SEALING_KEY_LEN] {
        self.seal.as_slice().try_into().expect("masked sealing key")
    }

    /// The PTA chain (POTA root, PTA certificate) the PID leaf chains to.
    fn pta_chain(&self) -> Vec<Vec<u8>> {
        let chain = make_pta_chain(&self.w.pota, &self.w.pta_pub);
        vec![chain.root_der, chain.pta_der]
    }

    /// Evidence over `seal` under the current identity key, which the
    /// reset regenerated.
    fn current_evidence(&self) -> ReceiverEvidence {
        let report = self
            .w
            .ctx
            .tbor(&TborKeyReportReq {
                session_id: self.w.sid(),
                masked_key: self.seal.clone(),
                report_data: [0; KEY_REPORT_DATA_LEN],
                auth_envelope: Vec::new(),
            })
            .expect("KeyReport")
            .report;
        build_evidence(
            &current_pid_pub(&self.w.ctx),
            &self.seal_pub,
            &self.sata,
            &self.w.pota,
            &report,
        )
    }
}

/// The partition's PID chain: `pta_chain` followed by the current PID leaf.
fn pid_chain(ctx: &TestCtx, pta_chain: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let leaf = ctx
        .tbor(&TborGetCertReq::new(2, 0))
        .expect("PID certificate")
        .certificate;
    pta_chain.iter().cloned().chain([leaf]).collect()
}

fn current_pid_pub(ctx: &TestCtx) -> [u8; RAW_PUB_LEN] {
    ctx.tbor(&TborPartInfoReq::new())
        .expect("PartInfo")
        .pid_pub_key
}

fn create_sd(
    ctx: &TestCtx,
    session_id: u16,
    evidence: &ReceiverEvidence,
    policy: &[u8],
) -> DdiResult<TborSdCreateRemoteBackupResp> {
    ctx.tbor_oob(
        &backup_request(session_id, evidence, policy),
        &evidence.oob(),
    )
}

/// DER SPKI of a raw P-384 `X ‖ Y` public key.
fn spki(raw_pub: &[u8; RAW_PUB_LEN]) -> Vec<u8> {
    let (x, y) = raw_pub.split_at(RAW_PUB_LEN / 2);
    EccPublicKey::from_coordinates(EccCurve::P384, x, y)
        .expect("P-384 public key")
        .to_vec()
        .expect("DER SPKI")
}

/// `SdRestoreRemoteBackup` of `src_remote_backup`, which `sender_pid_pub`
/// signed and sealed to `sealing_key`. The policy does not require a
/// trusted SA key, so the firmware authenticates the sender by signature
/// alone and no identity chains are sent.
fn restore_remote(
    ctx: &TestCtx,
    session_id: u16,
    sealing_key: [u8; MASKED_SEALING_KEY_LEN],
    policy: &[u8],
    sender_pid_pub: &[u8; RAW_PUB_LEN],
    src_remote_backup: [u8; POK_REMOTE_BACKUP_LEN],
    prev_sd_mk_backup: [u8; SD_MK_BACKUP_LEN],
) -> DdiResult<()> {
    ctx.tbor(&TborSdRestoreRemoteBackupReq {
        session_id,
        masked_sealing_key: sealing_key,
        policy: policy.to_vec(),
        sender_pid_pub_key: spki(sender_pid_pub),
        sender_mfgr_cert_chain: Vec::new(),
        sender_owner_cert_chain: Vec::new(),
        sender_part_owner_cert_chain: Vec::new(),
        src_remote_backup,
        prev_sd_mk_backup,
    })
    .map(|_| ())
}

/// `SdRestorePeerBackup` of `pok_peer_backup`, sealed to `sealing_key` by
/// the partition `sender` names.
fn restore_peer(
    ctx: &TestCtx,
    session_id: u16,
    sealing_key: [u8; MASKED_SEALING_KEY_LEN],
    policy: &[u8],
    sender: &ReceiverEvidence,
    pok_peer_backup: [u8; POK_REMOTE_BACKUP_LEN],
    prev_sd_mk_backup: [u8; SD_MK_BACKUP_LEN],
) -> DdiResult<()> {
    ctx.tbor_oob(
        &TborSdRestorePeerBackupReq {
            session_id,
            masked_sealing_key: sealing_key,
            policy: policy.to_vec(),
            src_mfgr_cert_chain: sender.mfgr.clone(),
            src_owner_cert_chain: sender.owner.clone(),
            src_part_owner_cert_chain: sender.part_owner.clone(),
            pok_peer_backup,
            prev_sd_mk_backup,
        },
        &sender.oob(),
    )
    .map(|_| ())
}

/// A TMK masked under the SD masking key and a Local-scope P-256 key.
fn darc_keys(ctx: &TestCtx, session_id: u16) -> ([u8; MASKED_TMK_LEN], TborEccGenerateKeyResp) {
    let tmk = masked_tmk(ctx, session_id);
    let ec = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");
    (tmk, ec)
}

fn wrap(
    ctx: &TestCtx,
    session_id: u16,
    masked_tmk: [u8; MASKED_TMK_LEN],
    masked_key: &[u8],
) -> DdiResult<Vec<u8>> {
    ctx.tbor(&TborDarcKeyWrapReq {
        session_id,
        masked_tmk,
        masked_key: masked_key.to_vec(),
    })
    .map(|resp| resp.wrapped_key)
}

fn unwrap(
    ctx: &TestCtx,
    session_id: u16,
    masked_tmk: [u8; MASKED_TMK_LEN],
    wrapped_key: &[u8],
) -> DdiResult<TborDarcKeyUnwrapResp> {
    ctx.tbor(&TborDarcKeyUnwrapReq {
        session_id,
        scope: KEY_SCOPE_LOCAL,
        key_usage: KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        masked_tmk,
        wrapped_key: wrapped_key.to_vec(),
    })
}

/// Exports `masked_tmk` to the key certified by `target_chain`.
fn export(
    ctx: &TestCtx,
    session_id: u16,
    masked_tmk: [u8; MASKED_TMK_LEN],
    policy: &[u8],
    target_chain: &[&[u8]],
) -> DdiResult<[u8; SEALED_TMK_LEN]> {
    ctx.tbor_oob(
        &TborDarcTmkExportReq {
            session_id,
            masked_tmk,
            policy: policy.to_vec(),
            target_cert_chain: descriptors(target_chain),
        },
        target_chain,
    )
    .map(|resp| resp.sealed_tmk)
}

/// Imports `sealed_tmk` to `receiver`, authenticated by the sender's PID
/// chain.
fn import(
    ctx: &TestCtx,
    session_id: u16,
    receiver: &KexKey,
    policy: &[u8],
    sealed_tmk: [u8; SEALED_TMK_LEN],
    sender_chain: &[Vec<u8>],
) -> DdiResult<[u8; MASKED_TMK_LEN]> {
    let der: Vec<&[u8]> = sender_chain.iter().map(Vec::as_slice).collect();
    ctx.tbor_oob(
        &TborDarcTmkImportReq {
            session_id,
            masked_kex_key: receiver.masked,
            policy: policy.to_vec(),
            sealed_tmk,
            remote_cert_chain: descriptors(&der),
        },
        &der,
    )
    .map(|resp| resp.masked_tmk.as_slice().try_into().expect("masked TMK"))
}

/// The SD masking key in force is the pre-reset one: a TMK masked under
/// it before the reset still wraps a key.
#[track_caller]
fn assert_sd_restored(w: &World, masked_tmk: [u8; MASKED_TMK_LEN], ec: &TborEccGenerateKeyResp) {
    assert_part_state(&w.ctx, PART_STATE_INITIALIZED, true);
    wrap(&w.ctx, w.sid(), masked_tmk, &ec.masked_key).expect("pre-NSSR TMK after restore");
}

/// SecurityDomain-scope keys are masked under the SD masking key; the
/// report shows a new one is usable after recovery.
#[test]
pub(super) fn nssr_sd_sealing_key_gen() {
    let (mut sd, _) = Sd::new();
    let report_data = [0x3C; KEY_REPORT_DATA_LEN];
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let seal = ctx.tbor(&TborSdSealingKeyGenReq {
            session_id,
            scope: SCOPE_SECURITY_DOMAIN,
        })?;
        let report = ctx
            .tbor(&TborKeyReportReq {
                session_id,
                masked_key: seal.masked_key.to_vec(),
                report_data,
                auth_envelope: Vec::new(),
            })
            .expect("KeyReport over the new sealing key")
            .report;
        verify_key_report(ctx, &report, &seal.pub_key, &report_data);
        Ok(())
    });
}

/// Once the SD is restored a create is refused as already initialized: the
/// host restores a security domain after a reset, it does not mint one.
#[test]
pub(super) fn nssr_sd_create_remote_backup() {
    let (mut sd, _) = Sd::new();
    let policy = sd.w.policy.clone();
    let create =
        |ctx: &TestCtx, session_id| create_sd(ctx, session_id, &sd.evidence, &policy).map(|_| ());
    assert_gated(&mut sd.w, create);
    sd.w.finish_recovery();
    expect_status(
        create(&sd.w.ctx, sd.w.sid()),
        TborStatus::SdAlreadyInitialized,
        "SdCreateRemoteBackup after the SD was restored",
    );
}

/// NSSR regenerates the partition identity key, so a backing-partition
/// policy built before the reset no longer names this partition. A reset
/// between `PartFinal` and SD creation therefore strands that policy.
#[test]
fn nssr_before_sd_create_strands_backing_policy() {
    let mut sd = Sd::provisioned();
    sd.w.nssr();
    sd.w.recover();
    let info = sd.w.ctx.tbor(&TborPartInfoReq::new()).expect("PartInfo");
    assert_ne!(
        info.pid_pub_key, sd.pid_pub,
        "NSSR must regenerate the identity key"
    );
    expect_status(
        create_sd(&sd.w.ctx, sd.w.sid(), &sd.evidence, &sd.w.policy),
        TborStatus::InvalidArg,
        "SdCreateRemoteBackup under the pre-NSSR backing policy",
    );
}

/// Reseals the pre-reset remote backup from the pre-reset receiver key to
/// a second pre-reset sealing key. Recovery skips the local SD restore;
/// the security domain is then restored from the last resealed backup,
/// which shows it carries the pre-reset BKS3.
#[test]
pub(super) fn nssr_sd_reseal_remote_backup() {
    let (mut sd, created) = Sd::new();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    let (dest_seal, dest_report) = masked_key_and_report(&sd.w.ctx, sd.w.sid());
    let evidence = build_reseal_evidence(&sd.pid_pub, &sd.w.pota, &sd.w.pota, &dest_report);
    let policy = sd.w.policy.clone();
    sd.w.sd_backups = None;
    let mut resealed = None;
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let req = reseal_request(
            session_id,
            sd.seal.clone(),
            &evidence,
            &policy,
            &created.pok_remote_backup,
        );
        resealed = Some(ctx.tbor_oob(&req, &evidence.oob())?.dst_remote_backup);
        Ok(())
    });
    restore_remote(
        &sd.w.ctx,
        sd.w.sid(),
        dest_seal.try_into().expect("masked sealing key"),
        &policy,
        &current_pid_pub(&sd.w.ctx),
        resealed.expect("resealed backup"),
        created.sd_mk_backup,
    )
    .expect("SdRestoreRemoteBackup from the resealed backup");
    assert_sd_restored(&sd.w, tmk, &ec);
}

/// The local-reboot recovery path, which [`World::finish_recovery`] also
/// takes for every other SD/DARC row.
#[test]
pub(super) fn nssr_sd_restore_local_backup() {
    let (mut sd, created) = Sd::new();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    sd.w.sd_backups = None;
    let restore = |ctx: &TestCtx, session_id| {
        ctx.tbor(&TborSdRestoreLocalBackupReq {
            session_id,
            pok_local_backup: created.pok_local_backup.to_vec(),
            sd_mk_backup: created.sd_mk_backup.to_vec(),
        })
        .map(|_| ())
    };
    expect_status(
        restore(&sd.w.ctx, sd.w.sid()),
        TborStatus::SdAlreadyInitialized,
        "SdRestoreLocalBackup over the live SD",
    );
    assert_gated(&mut sd.w, restore);
    sd.w.finish_recovery();
    assert_part_state(&sd.w.ctx, PART_STATE_INITIALIZED, false);
    restore(&sd.w.ctx, sd.w.sid()).expect("SdRestoreLocalBackup after recovery");
    assert_sd_restored(&sd.w, tmk, &ec);
}

/// Recovery from the self-backup sealed to the partition's own Local-scope
/// sealing key instead of the local backups.
#[test]
pub(super) fn nssr_sd_restore_remote_backup() {
    let (mut sd, created) = Sd::new();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    sd.w.sd_backups = None;
    let policy = sd.w.policy.clone();
    let sealing_key = sd.sealing_key();
    let restore = |ctx: &TestCtx, session_id| {
        restore_remote(
            ctx,
            session_id,
            sealing_key,
            &policy,
            &sd.pid_pub,
            created.pok_remote_backup,
            created.sd_mk_backup,
        )
    };
    expect_status(
        restore(&sd.w.ctx, sd.w.sid()),
        TborStatus::SdAlreadyInitialized,
        "SdRestoreRemoteBackup over the live SD",
    );
    assert_gated(&mut sd.w, restore);
    sd.w.finish_recovery();
    restore(&sd.w.ctx, sd.w.sid()).expect("SdRestoreRemoteBackup after recovery");
    assert_sd_restored(&sd.w, tmk, &ec);
}

/// Seals the pre-reset local backup to the partition itself. Recovery
/// skips the local SD restore; the security domain is then restored from
/// the last peer backup, which shows it carries the pre-reset BKS3.
#[test]
pub(super) fn nssr_sd_create_peer_backup() {
    let (mut sd, created) = Sd::new();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    let policy = sd.w.policy.clone();
    sd.w.sd_backups = None;
    let mut peer = None;
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let req = create_peer_req(session_id, &sd.evidence, &policy, &created.pok_local_backup);
        peer = Some(ctx.tbor_oob(&req, &sd.evidence.oob())?.pok_peer_backup);
        Ok(())
    });
    restore_peer(
        &sd.w.ctx,
        sd.w.sid(),
        sd.sealing_key(),
        &policy,
        &sd.current_evidence(),
        peer.expect("peer backup"),
        created.sd_mk_backup,
    )
    .expect("SdRestorePeerBackup from the peer backup");
    assert_sd_restored(&sd.w, tmk, &ec);
}

/// Recovery from a peer backup the partition sealed to itself.
#[test]
pub(super) fn nssr_sd_restore_peer_backup() {
    let (mut sd, created) = Sd::new();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    let pok_peer_backup =
        sd.w.ctx
            .tbor_oob(
                &create_peer_req(
                    sd.w.sid(),
                    &sd.evidence,
                    &sd.w.policy,
                    &created.pok_local_backup,
                ),
                &sd.evidence.oob(),
            )
            .expect("SdCreatePeerBackup")
            .pok_peer_backup;
    sd.w.sd_backups = None;
    let policy = sd.w.policy.clone();
    let sealing_key = sd.sealing_key();
    let restore = |ctx: &TestCtx, session_id| {
        restore_peer(
            ctx,
            session_id,
            sealing_key,
            &policy,
            &sd.evidence,
            pok_peer_backup,
            created.sd_mk_backup,
        )
    };
    expect_status(
        restore(&sd.w.ctx, sd.w.sid()),
        TborStatus::SdAlreadyInitialized,
        "SdRestorePeerBackup over the live SD",
    );
    assert_gated(&mut sd.w, restore);
    sd.w.finish_recovery();
    restore(&sd.w.ctx, sd.w.sid()).expect("SdRestorePeerBackup after recovery");
    assert_sd_restored(&sd.w, tmk, &ec);
}

#[test]
pub(super) fn nssr_darc_kex_key_gen() {
    let mut w = World::new();
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let kex = ctx.tbor(&TborDarcKexKeyGenReq {
            session_id,
            scope: SCOPE_LOCAL,
        })?;
        assert!(kex.pub_key.iter().any(|&b| b != 0), "kex public key");
        Ok(())
    });
}

/// A new TMK round-trips a pre-reset key.
#[test]
pub(super) fn nssr_darc_tmk_gen() {
    let (mut sd, _) = Sd::new();
    let (_, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let tmk = ctx
            .tbor(&TborDarcTmkGenReq { session_id })?
            .masked_tmk
            .as_slice()
            .try_into()
            .expect("masked TMK");
        let wrapped = wrap(ctx, session_id, tmk, &ec.masked_key).expect("DarcKeyWrap");
        let unwrapped = unwrap(ctx, session_id, tmk, &wrapped).expect("DarcKeyUnwrap");
        assert_eq!(unwrapped.pub_key, ec.pub_key, "wrapped key must round-trip");
        Ok(())
    });
}

/// Wraps a pre-reset key under a pre-reset TMK; unwrapping the result
/// must give back the same key.
#[test]
pub(super) fn nssr_darc_key_wrap() {
    let (mut sd, _) = Sd::new();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let wrapped = wrap(ctx, session_id, tmk, &ec.masked_key)?;
        let unwrapped = unwrap(ctx, session_id, tmk, &wrapped).expect("DarcKeyUnwrap");
        assert_eq!(unwrapped.pub_key, ec.pub_key, "wrapped key must round-trip");
        Ok(())
    });
}

/// Unwraps a key wrapped before the reset.
#[test]
pub(super) fn nssr_darc_key_unwrap() {
    let (mut sd, _) = Sd::new();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sd.w.sid());
    let wrapped = wrap(&sd.w.ctx, sd.w.sid(), tmk, &ec.masked_key).expect("DarcKeyWrap");
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let unwrapped = unwrap(ctx, session_id, tmk, &wrapped)?;
        assert_eq!(unwrapped.pub_key, ec.pub_key, "pre-NSSR wrapped key");
        Ok(())
    });
}

/// Exports a pre-reset TMK to a pre-reset key-exchange key certified under
/// the DATA anchor. Each export is imported under the PID chain of the
/// identity that signed it, and must unwrap a key wrapped under the
/// original TMK before the reset.
#[test]
pub(super) fn nssr_darc_tmk_export() {
    let (mut sd, _) = Sd::new();
    let sid = sd.w.sid();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sid);
    let wrapped = wrap(&sd.w.ctx, sid, tmk, &ec.masked_key).expect("DarcKeyWrap");
    let target = kex_key(&sd.w.ctx, sid);
    let target_chain = make_chain(&sd.data, &target.pub_raw);
    let pta_chain = sd.pta_chain();
    let policy = sd.w.policy.clone();
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let sealed_tmk = export(ctx, session_id, tmk, &policy, &target_chain.der_items())?;
        let imported = import(
            ctx,
            session_id,
            &target,
            &policy,
            sealed_tmk,
            &pid_chain(ctx, &pta_chain),
        )
        .expect("DarcTmkImport of the export");
        let unwrapped =
            unwrap(ctx, session_id, imported, &wrapped).expect("unwrap under the imported TMK");
        assert_eq!(
            unwrapped.pub_key, ec.pub_key,
            "the export must carry the pre-NSSR TMK"
        );
        Ok(())
    });
}

/// Imports a TMK exported before the reset, under the pre-reset PID chain,
/// then unwraps under it a key wrapped under the original TMK before the
/// reset.
#[test]
pub(super) fn nssr_darc_tmk_import() {
    let (mut sd, _) = Sd::new();
    let sid = sd.w.sid();
    let (tmk, ec) = darc_keys(&sd.w.ctx, sid);
    let wrapped = wrap(&sd.w.ctx, sid, tmk, &ec.masked_key).expect("DarcKeyWrap");
    let target = kex_key(&sd.w.ctx, sid);
    let target_chain = make_chain(&sd.data, &target.pub_raw);
    let sealed_tmk = export(&sd.w.ctx, sid, tmk, &sd.w.policy, &target_chain.der_items())
        .expect("DarcTmkExport");
    let sender_chain = pid_chain(&sd.w.ctx, &sd.pta_chain());
    let policy = sd.w.policy.clone();
    assert_in_session_contract(&mut sd.w, |ctx, session_id| {
        let imported = import(ctx, session_id, &target, &policy, sealed_tmk, &sender_chain)?;
        let unwrapped =
            unwrap(ctx, session_id, imported, &wrapped).expect("unwrap under the imported TMK");
        assert_eq!(
            unwrapped.pub_key, ec.pub_key,
            "imported TMK must be the exported one"
        );
        Ok(())
    });
}
