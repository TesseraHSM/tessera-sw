// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Regression test for a partition without a `Masked_BK_BOOT` reaching NSSR.
//!
//! After an update from another firmware family, the security processor
//! rebuilds the partition store: a rebuilt partition has its resources and
//! identity but no `Masked_BK_BOOT`. Opening a session derives the session
//! key from `BK_BOOT`, so such a partition must get a new `Masked_BK_BOOT`
//! before it is published `Enabled`, or every session open fails.
//!
//! The test clears the key with the test-hook
//! [`TestActionRequest::ClearMaskedBkBoot`], checks that a session can no
//! longer be opened, resets the partition with an NSSR, and checks that a
//! session opens again. The Enable path is covered by
//! `tbor_crash_recovery.rs`, whose crash recovery disables and re-enables
//! the partition.
//!
//! Behaviour on this firmware:
//! - Runs on the socket simulator and on a device (PF or VF); Duo, which
//!   has no MBOR, is skipped.
//! - Reads the firmware's test capabilities first. With Tessera test hooks
//!   the action must succeed; without them it must return exactly
//!   [`DdiStatus::UnsupportedCmd`] (a production image), and the case ends
//!   there. Firmware that predates the capability query is skipped.
//! - Holds the test-hook suite's cross-process lock.

#![allow(clippy::unwrap_used)]

mod common;

use common::HardwareTestLock;
use test_with_tracing::test;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::helper_test_capabilities;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_cu;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::CU_PSK_ID;
use tsra_ddi_tbor_test_harness::ROTATED_CU_PSK;
use tsra_ddi_tbor_types::TborStatus;

/// `HsmError::PartPropNotFound`: the partition has no `Masked_BK_BOOT`.
const PART_PROP_NOT_FOUND: TborStatus = TborStatus(0x0870_00FF);

/// Clear `Masked_BK_BOOT` on an `Enabled` partition, then NSSR: the
/// migration must create a new one, so a session opens again.
#[test]
fn test_nssr_creates_missing_masked_bk_boot() {
    let _hardware_test_lock = HardwareTestLock::acquire();
    let ctx = TestCtx::new();
    if ctx.is_duo() {
        println!("Skipped: Duo has no MBOR test hooks.");
        return;
    }

    // Test actions need a session that is past the default-PSK gate.
    let cu = bootstrap_rotated_cu(&ctx, &ROTATED_CU_PSK);
    let caps = helper_test_capabilities(ctx.dev(), cu.session_id);
    if let Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd)) = &caps {
        println!("Firmware has no test-capability query; skipping.");
        ctx.session_close(cu.session_id).unwrap();
        return;
    }
    assert!(caps.is_ok(), "TestCapabilities failed: {caps:?}");
    let has_test_hooks = caps.unwrap() & TEST_CAP_TSRA_TEST_HOOKS != 0;

    let resp = helper_test_action_cmd(
        ctx.dev(),
        cu.session_id,
        TestActionRequest::ClearMaskedBkBoot,
    );
    if !has_test_hooks {
        // A production image must refuse the test action, and nothing else.
        assert!(
            matches!(resp, Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd))),
            "without test hooks ClearMaskedBkBoot must return UnsupportedCmd: {resp:?}"
        );
        ctx.session_close(cu.session_id).unwrap();
        return;
    }
    let resp = resp.unwrap();
    assert_eq!(resp.hdr.sess_id, Some(cu.session_id));
    assert_eq!(resp.hdr.status, DdiStatus::Success);
    let close = ctx.session_close(cu.session_id);
    assert!(close.is_ok(), "CU session close failed: {close:?}");

    // Without `Masked_BK_BOOT` no session can be opened. Use a separate
    // handle, so the handshake left pending here does not hold this one.
    {
        let probe = TestCtx::new_with_path(ctx.path());
        let opts = SessionOpenInitOptions::new(CU_PSK_ID, SessionSuite::EcdhP384)
            .with_psk(&ROTATED_CU_PSK);
        let pending = probe.session_open_init_with_options(opts);
        assert!(pending.is_ok(), "SessionOpenInit failed: {pending:?}");
        let finish = probe.session_open_finish(pending.unwrap());
        assert!(
            matches!(finish, Err(DdiError::TborStatus(PART_PROP_NOT_FOUND))),
            "without Masked_BK_BOOT SessionOpenFinish must fail with \
             PartPropNotFound: {finish:?}"
        );
    }

    // NSSR migrates the partition, which must create a new
    // `Masked_BK_BOOT`; it also returns the PSKs to their defaults.
    let erase = ctx.erase();
    assert!(erase.is_ok(), "NSSR failed: {erase:?}");
    let session = ctx.open_session(CU_PSK_ID, SessionSuite::EcdhP384);
    assert!(
        session.is_ok(),
        "after NSSR a session must open again: {session:?}"
    );
    let close = session.unwrap().close();
    assert!(close.is_ok(), "CU session close failed: {close:?}");
}
