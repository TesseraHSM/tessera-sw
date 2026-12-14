// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NSSR rows for the session-lifecycle and provisioning opcodes, and the
//! recovery paths built from them: a reset in the middle of a handshake,
//! a reopen or re-provisioning, a second reset before recovery completes,
//! Crypto-User recovery, and recovery through a fresh CO session.

use tsra_ddi_interface::DdiDev;
use tsra_ddi_interface::DdiResult;
use tsra_ddi_tbor_test_harness::assertions::assert_fw_rejects;
use tsra_ddi_tbor_test_harness::assertions::assert_session_rejects;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_cu;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain;
use tsra_ddi_tbor_test_harness::x509_fixture::pta_pub_from_csr;
use tsra_ddi_tbor_test_harness::SessionHandshake;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::CO_PSK_ID;
use tsra_ddi_tbor_test_harness::CU_PSK_ID;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_test_harness::ROTATED_CU_PSK;
use tsra_ddi_tbor_types::TborHashReq;
use tsra_ddi_tbor_types::TborKeyReportReq;
use tsra_ddi_tbor_types::TborSdSealingKeyGenReq;
use tsra_ddi_tbor_types::TborSessionClosePlainReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::AES_KEY_SIZE_256;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::KEY_REPORT_DATA_LEN;
use tsra_ddi_tbor_types::PSK_LEN;

use super::expect_stale;
use super::expect_status;
use super::keys::aes_fingerprint;
use super::provision;
use super::reopen;
use super::World;
use crate::commands::aes_generate_key::generate_key;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::key_report::verify_key_report;
use crate::commands::part_info::assert_part_state;
use crate::commands::part_info::PART_STATE_INITIALIZING;
use crate::commands::part_init::mach_seed;

/// A Local-scope AES key and its fingerprint, taken before the reset.
fn local_key(ctx: &TestCtx, session_id: u16) -> (Vec<u8>, Vec<u8>) {
    let key = generate_key(ctx, session_id, SCOPE_LOCAL, AES_KEY_SIZE_256);
    let fingerprint = aes_fingerprint(ctx, session_id, &key).expect("fingerprint");
    (key, fingerprint)
}

#[track_caller]
fn assert_key_restored(ctx: &TestCtx, session_id: u16, (key, before): &(Vec<u8>, Vec<u8>)) {
    let after = aes_fingerprint(ctx, session_id, key).expect("Local key after recovery");
    assert_eq!(&after, before, "Local key must survive the NSSR");
}

fn hash(ctx: &TestCtx, session_id: u16) -> DdiResult<Vec<u8>> {
    ctx.tbor(&TborHashReq {
        session_id,
        algo: HASH_ALGO_SHA256,
        out_len: None,
        msg: b"abc".to_vec(),
    })
    .map(|resp| resp.digest)
}

/// The CO's only slot is held for its reopen, so a fresh CO open is
/// refused and the session can still be reopened. A CU opens under its
/// reverted default PSK and is then held at the default-PSK gate.
#[test]
pub(super) fn nssr_session_open_init() {
    let mut w = World::new();
    w.nssr();
    let other = TestCtx::new_with_path(w.ctx.path());
    expect_status(
        other.session_open_init(CO_PSK_ID, w.co.suite),
        TborStatus::VaultSessionLimitReached,
        "CO open while its slot awaits reopen",
    );
    let pending = other
        .session_open_init(CU_PSK_ID, w.co.suite)
        .expect("CU open under the default PSK");
    let cu = other.session_open_finish(pending).expect("CU open finish");
    expect_status(
        hash(&other, cu.session_id),
        TborStatus::DefaultPskMustRotate,
        "fresh CU session under the default PSK",
    );
    w.reopen();
}

/// Reopen authenticates with the role's current PSK, which the reset
/// reverted: a reopen keyed with the pre-reset PSK fails at Finish, and a
/// retry under the default PSK replaces it. Two resets in a row need no
/// extra steps.
#[test]
fn nssr_reopen_needs_the_default_psk() {
    let mut w = World::new();
    let cu_ctx = TestCtx::new_with_path(w.ctx.path());
    let cu = bootstrap_rotated_cu(&cu_ctx, &ROTATED_CU_PSK);
    let co_key = local_key(&w.ctx, w.sid());
    let cu_key = local_key(&cu_ctx, cu.session_id);
    w.nssr();
    w.nssr();
    let roles: [(&TestCtx, &SessionHandshake, &[u8]); 2] = [
        (&w.ctx, &w.co, &ROTATED_CO_PSK),
        (&cu_ctx, &cu, &ROTATED_CU_PSK),
    ];
    for (ctx, session, rotated_psk) in roles {
        let pending = ctx
            .session_open_init_with_options(
                SessionOpenInitOptions::new(session.psk_id, session.suite)
                    .with_psk(rotated_psk)
                    .for_reopen(session.session_id),
            )
            .expect("reopen Init keyed with the pre-NSSR PSK");
        let err = ctx
            .session_reopen_finish(pending, session)
            .map(|reopened| reopened.session_id)
            .expect_err("reopen Finish keyed with the pre-NSSR PSK");
        assert_fw_rejects(&err, TborStatus::SessionTransportError);
    }
    w.recover();
    assert_key_restored(&w.ctx, w.sid(), &co_key);
    let cu = reopen(&cu_ctx, &cu, None).expect("CU reopen under the default PSK");
    cu_ctx
        .psk_change(&cu, &ROTATED_CU_PSK)
        .expect("re-rotate the CU PSK");
    assert_key_restored(&cu_ctx, cu.session_id, &cu_key);
}

/// The reset discards a Pending open, so its sealed Finish no longer
/// authenticates (a transport failure). The host flushes the dead slot, as
/// the SDK does after a failed open, and restarts the handshake on the same
/// handle.
#[test]
pub(super) fn nssr_session_open_finish() {
    let w = World::new();
    let other = TestCtx::new_with_path(w.ctx.path());
    let pending = other
        .session_open_init(CU_PSK_ID, w.co.suite)
        .expect("CU open Init");
    let dead = pending.session_id;
    w.nssr();
    let err = other
        .session_open_finish(pending)
        .map(|session| session.session_id)
        .expect_err("open Finish after the NSSR");
    assert_session_rejects(&err, TborStatus::SessionTransportError);
    // A transport that already released the slot from the handle refuses
    // the flush; the SDK ignores its result too.
    let _ = other.dev().flush_session(dead);
    let pending = other
        .session_open_init(CU_PSK_ID, w.co.suite)
        .expect("restarted CU open Init");
    other
        .session_open_finish(pending)
        .expect("restarted CU open Finish");
}

/// A reset between the two halves of a reopen returns the slot to
/// NeedsRenegotiation, so its Finish is refused as stale; the host
/// restarts the reopen.
#[test]
fn nssr_between_reopen_init_and_finish() {
    let mut w = World::new();
    let key = local_key(&w.ctx, w.sid());
    w.nssr();
    let pending = w
        .ctx
        .session_open_init_with_options(
            SessionOpenInitOptions::new(CO_PSK_ID, w.co.suite).for_reopen(w.sid()),
        )
        .expect("reopen Init");
    w.nssr();
    expect_stale(
        w.ctx
            .session_reopen_finish(pending, &w.co)
            .map(|session| session.session_id),
        "reopen Finish after a second NSSR",
    );
    w.recover();
    assert_key_restored(&w.ctx, w.sid(), &key);
}

/// A protected `SessionClose` cannot reach a stale session. A reopened
/// session closes under the default PSK, which allows `SessionClose`; a
/// stale one is discarded by its handle with the plaintext close and can
/// no longer be reopened. Either way the handle can open a fresh session.
#[test]
pub(super) fn nssr_session_close() {
    let mut w = World::new();
    let cu_ctx = TestCtx::new_with_path(w.ctx.path());
    let cu = bootstrap_rotated_cu(&cu_ctx, &ROTATED_CU_PSK);
    w.nssr();
    expect_stale(
        w.ctx.session_close(w.sid()),
        "protected close of the stale CO session",
    );
    expect_stale(
        cu_ctx.session_close(cu.session_id),
        "protected close of the stale CU session",
    );

    w.reopen();
    w.ctx
        .session_close(w.sid())
        .expect("protected close under the default PSK");

    cu_ctx
        .tbor(&TborSessionClosePlainReq {
            session_id: cu.session_id,
        })
        .expect("plaintext close of the stale CU session");
    let err = reopen(&cu_ctx, &cu, None)
        .map(|session| session.session_id)
        .expect_err("reopen of a closed slot");
    assert_session_rejects(&err, TborStatus::SessionNotFound);

    for (ctx, role) in [(&w.ctx, CO_PSK_ID), (&cu_ctx, CU_PSK_ID)] {
        ctx.open_session(role, w.co.suite)
            .expect("fresh session in the freed slot")
            .close()
            .expect("close the fresh session");
    }
}

/// `PskChange` is allowed under the default PSK, since it is how the host
/// leaves it, and stays one-shot per session. The reset re-arms the change
/// the session spent before it.
#[test]
pub(super) fn nssr_psk_change() {
    const OTHER_PSK: [u8; PSK_LEN] = [0x5C; PSK_LEN];
    let mut w = World::new();
    w.ctx
        .psk_change(&w.co, &OTHER_PSK)
        .expect("PskChange before the NSSR");
    expect_status(
        w.ctx.psk_change(&w.co, &ROTATED_CO_PSK),
        TborStatus::PskChangeAlreadyUsed,
        "second PskChange before the NSSR",
    );
    w.nssr();
    expect_stale(
        w.ctx.psk_change(&w.co, &ROTATED_CO_PSK),
        "stale session after NSSR",
    );
    w.reopen();
    w.ctx
        .psk_change(&w.co, &ROTATED_CO_PSK)
        .expect("PskChange under the default PSK");
    expect_status(
        w.ctx.psk_change(&w.co, &OTHER_PSK),
        TborStatus::PskChangeAlreadyUsed,
        "second PskChange on the reopened session",
    );
    w.reprovision();
}

/// The reset returns the partition to `Enabled`. `PartInit` with the
/// pre-reset inputs re-derives the same PTA key, so the host can keep
/// its PTA certificate.
#[test]
pub(super) fn nssr_part_init() {
    let mut w = World::new();
    let part_init = |w: &World| {
        w.ctx
            .part_init(&w.co, &mach_seed(), &w.policy)
            .map(|resp| pta_pub_from_csr(&resp.pta_csr))
    };
    w.nssr();
    expect_stale(part_init(&w), "stale session after NSSR");
    w.reopen();
    expect_status(
        part_init(&w),
        TborStatus::DefaultPskMustRotate,
        "session reopened under the default PSK",
    );
    w.ctx
        .psk_change(&w.co, &ROTATED_CO_PSK)
        .expect("re-rotate the CO PSK");
    let pta_pub = part_init(&w).expect("PartInit after recovery");
    assert_eq!(pta_pub, w.pta_pub, "PartInit must re-derive the PTA key");
    assert_part_state(&w.ctx, PART_STATE_INITIALIZING, false);
}

/// A reset between `PartInit` and `PartFinal` (here, while recovering
/// from an earlier one) returns the partition to `Enabled`: `PartFinal`
/// alone is refused and the host restarts from `PartInit`.
#[test]
pub(super) fn nssr_part_final() {
    let mut w = World::new();
    let key = local_key(&w.ctx, w.sid());
    w.nssr();
    w.reopen();
    w.ctx
        .psk_change(&w.co, &ROTATED_CO_PSK)
        .expect("re-rotate the CO PSK");
    let init = w
        .ctx
        .part_init(&w.co, &mach_seed(), &w.policy)
        .expect("PartInit");
    let chain = make_pta_chain(&w.pota, &pta_pub_from_csr(&init.pta_csr));
    let part_final = |w: &World| {
        w.ctx
            .part_final(&w.co, &w.policy, &w.local_mk_backup, &chain.der_items())
            .map(|resp| resp.local_mk_backup)
    };

    w.nssr();
    expect_stale(part_final(&w), "stale session after NSSR");
    w.reopen();
    expect_status(
        part_final(&w),
        TborStatus::DefaultPskMustRotate,
        "session reopened under the default PSK",
    );
    w.ctx
        .psk_change(&w.co, &ROTATED_CO_PSK)
        .expect("re-rotate the CO PSK");
    expect_status(
        part_final(&w),
        TborStatus::InvalidArg,
        "PartFinal without a PartInit after the NSSR",
    );
    w.reprovision();
    assert_key_restored(&w.ctx, w.sid(), &key);
}

/// A Crypto-User session, on its own handle, recovers the same way once
/// the CO has re-provisioned the partition.
#[test]
fn nssr_cu_session_recovers() {
    let mut w = World::new();
    let cu_ctx = TestCtx::new_with_path(w.ctx.path());
    let cu = bootstrap_rotated_cu(&cu_ctx, &ROTATED_CU_PSK);
    let key = local_key(&cu_ctx, cu.session_id);

    w.nssr();
    expect_stale(
        aes_fingerprint(&cu_ctx, cu.session_id, &key.0),
        "stale CU session after NSSR",
    );
    w.recover();
    let cu = reopen(&cu_ctx, &cu, None).expect("CU reopen under the default PSK");
    expect_status(
        aes_fingerprint(&cu_ctx, cu.session_id, &key.0),
        TborStatus::DefaultPskMustRotate,
        "CU session reopened under the default PSK",
    );
    cu_ctx
        .psk_change(&cu, &ROTATED_CU_PSK)
        .expect("re-rotate the CU PSK");
    assert_key_restored(&cu_ctx, cu.session_id, &key);
}

/// Recovery without a reopen: discard the stale CO session with the
/// plaintext close, rotate the PSK on a fresh one and re-provision.
/// Local-scope keys come back from `local_mk_backup`, Session-scope keys
/// are lost with the old session, and the fresh session can `KeyReport`.
#[test]
fn nssr_recover_through_fresh_co_session() {
    let w = World::new();
    let key = local_key(&w.ctx, w.sid());
    let session_key = generate_key(&w.ctx, w.sid(), SCOPE_SESSION, AES_KEY_SIZE_256);
    let seal = w
        .ctx
        .tbor(&TborSdSealingKeyGenReq {
            session_id: w.sid(),
            scope: SCOPE_LOCAL,
        })
        .expect("SdSealingKeyGen");

    w.nssr();
    w.ctx
        .tbor(&TborSessionClosePlainReq {
            session_id: w.sid(),
        })
        .expect("plaintext close of the stale session");
    let co = bootstrap_rotated_co(&w.ctx, &ROTATED_CO_PSK);
    provision(&w.ctx, &co, &w.pota, &w.policy, &w.local_mk_backup);

    assert_key_restored(&w.ctx, co.session_id, &key);
    expect_status(
        aes_fingerprint(&w.ctx, co.session_id, &session_key),
        TborStatus::AesGcmDecryptTagDoesNotMatch,
        "Session-scope key of the closed session",
    );
    let report_data = [0xA5; KEY_REPORT_DATA_LEN];
    let report = w
        .ctx
        .tbor(&TborKeyReportReq {
            session_id: co.session_id,
            masked_key: seal.masked_key.to_vec(),
            report_data,
            auth_envelope: Vec::new(),
        })
        .expect("KeyReport on a fresh session")
        .report;
    verify_key_report(&w.ctx, &report, &seal.pub_key, &report_data);
}
