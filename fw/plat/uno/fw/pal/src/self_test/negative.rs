// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Negative self-test IDs and, with `fips_validation_hooks`, one-shot selection.
//!
//! The selected test ID lives in one DTCM word shared with Admin: Admin
//! reaches it at global `0x6063_F834`, the HSM at local `0x2003_F834`.
//! Admin clears it at boot and, before sending `Start`, writes the ID from
//! the SP pre-operational marker. The HSM writes HSM IDs for periodic
//! requests. Each core clears only IDs of the self-tests it runs, so the HSM
//! never touches an Admin ID.
//!
//! [`NegativeSelfTest`] decodes the IDs. IDs 0-4 select the AES XTS (0, 1)
//! and GCM (2-4) self-tests. With `bulk_crypto` Admin runs them on the FP
//! cores; otherwise the HSM serves bulk IOs on the BCP and one HSM KAT covers
//! each group of IDs.

#[cfg(feature = "fips_validation_hooks")]
use core::sync::atomic::Ordering;
#[cfg(feature = "fips_validation_hooks")]
use core::sync::atomic::fence;

#[cfg(feature = "fips_validation_hooks")]
use tsra_fw_core_self_test::ids::NO_NEGATIVE_SELF_TEST;
use tsra_fw_core_self_test::ids::NegativeSelfTest;
#[cfg(feature = "fips_validation_hooks")]
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
#[cfg(feature = "fips_validation_hooks")]
use tsra_fw_uno_reg_soc::hsm_dtcm::HSM_DTCM_BASE;
#[cfg(feature = "fips_validation_hooks")]
use tsra_fw_uno_reg_soc::hsm_dtcm::NEGATIVE_SELF_TEST_ID_OFFSET;

use super::SelfTest;

pub(crate) enum NegativeTarget {
    Admin,
    Hsm(SelfTest),
}

/// Maps a negative self-test ID to the core that runs the selected test.
pub(crate) fn classify(id: u32) -> HsmResult<NegativeTarget> {
    Ok(match NegativeSelfTest::from_id(id)? {
        #[cfg(feature = "bulk_crypto")]
        NegativeSelfTest::AesXts | NegativeSelfTest::AesGcm => NegativeTarget::Admin,
        #[cfg(not(feature = "bulk_crypto"))]
        NegativeSelfTest::AesXts => NegativeTarget::Hsm(SelfTest::BulkAesXts),
        #[cfg(not(feature = "bulk_crypto"))]
        NegativeSelfTest::AesGcm => NegativeTarget::Hsm(SelfTest::BulkAesGcm),
        NegativeSelfTest::AdminAesEcb | NegativeSelfTest::AdminAesKwp => NegativeTarget::Admin,
        NegativeSelfTest::AesCbc => NegativeTarget::Hsm(SelfTest::AesCbc),
        NegativeSelfTest::Rng => NegativeTarget::Hsm(SelfTest::Rng),
        NegativeSelfTest::Ecdh(n) => NegativeTarget::Hsm(SelfTest::Ecdh(n)),
        NegativeSelfTest::Ecdsa(n) => NegativeTarget::Hsm(SelfTest::Ecdsa(n)),
        NegativeSelfTest::RsaModExp(n) => NegativeTarget::Hsm(SelfTest::RsaModExp(n)),
        NegativeSelfTest::RsaModExpCrt(n) => NegativeTarget::Hsm(SelfTest::RsaModExpCrt(n)),
        NegativeSelfTest::Hkdf => NegativeTarget::Hsm(SelfTest::Hkdf),
        NegativeSelfTest::Kbkdf => NegativeTarget::Hsm(SelfTest::Kbkdf),
        NegativeSelfTest::AesEcb => NegativeTarget::Hsm(SelfTest::AesEcb),
        NegativeSelfTest::AesKwp => NegativeTarget::Hsm(SelfTest::AesKwp),
    })
}

/// Returns the ID the HSM writes to select `test`.
///
/// A KAT selected by several IDs uses the lowest of them.
#[cfg(feature = "fips_validation_hooks")]
fn test_id(test: SelfTest) -> HsmResult<u32> {
    test.negative_test().id()
}

#[cfg(feature = "fips_validation_hooks")]
fn negative_self_test_id() -> *mut u32 {
    (HSM_DTCM_BASE + NEGATIVE_SELF_TEST_ID_OFFSET) as *mut u32
}

#[cfg(feature = "fips_validation_hooks")]
#[allow(unsafe_code)]
fn read() -> u32 {
    fence(Ordering::SeqCst);
    // SAFETY: Aligned DTCM word reserved for this selection; see module docs.
    unsafe { negative_self_test_id().read_volatile() }
}

#[cfg(feature = "fips_validation_hooks")]
#[allow(unsafe_code)]
fn write(id: u32) {
    // SAFETY: Aligned DTCM word reserved for this selection; see module docs.
    unsafe { negative_self_test_id().write_volatile(id) };
    fence(Ordering::SeqCst);
}

/// Returns the HSM self-test selected to fail, leaving the word unchanged.
///
/// Returns `None` when nothing is selected or the ID belongs to Admin.
#[cfg(feature = "fips_validation_hooks")]
pub(super) fn selected_hsm_test() -> HsmResult<Option<SelfTest>> {
    match read() {
        NO_NEGATIVE_SELF_TEST => Ok(None),
        id => Ok(match classify(id)? {
            NegativeTarget::Hsm(test) => Some(test),
            NegativeTarget::Admin => None,
        }),
    }
}

/// Selects `test` to fail on its next run; the word must be empty.
#[cfg(feature = "fips_validation_hooks")]
pub(super) fn stage(test: SelfTest) -> HsmResult<()> {
    if read() != NO_NEGATIVE_SELF_TEST {
        return Err(HsmError::PendingIo);
    }
    let id = test_id(test)?;
    write(id);
    if read() != id {
        return Err(HsmError::InternalError);
    }
    Ok(())
}

/// Clears the word and returns `true` when `test` is the selected test.
#[cfg(feature = "fips_validation_hooks")]
pub(super) fn take_negative_self_test(test: SelfTest) -> HsmResult<bool> {
    if selected_hsm_test()? == Some(test) {
        write(NO_NEGATIVE_SELF_TEST);
        return Ok(true);
    }
    Ok(false)
}
