// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TestAction::TestCapabilities` (action 28): report the test-only features
//! built in.
//!
//! Compiled whenever either hook feature is, so a host can tell which hooks
//! an image has before it relies on them. A production image has neither
//! feature, has no `TestAction`, and answers `UnsupportedCmd` instead. The
//! bitmap travels in the `TestAction` response `result`; its bits match the
//! host test-hooks crate's `TEST_CAP_*` constants, and unassigned bits are
//! reserved and zero.

use tsra_fw_ddi_mbor::MborDecoder;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmResult;

use super::common::ReqHdr;
use super::test_action::encode_result;
use super::test_action::expect_empty_payload;
use crate::UnoHsmIo;
use crate::pal::UnoHsmPal;

/// Tessera test hooks (`tsra_test_hooks`).
const TEST_CAP_TSRA_TEST_HOOKS: u32 = 1 << 0;

/// FIPS validation hooks (`fips_validation_hooks`).
const TEST_CAP_FIPS_VALIDATION_HOOKS: u32 = 1 << 1;

/// CDMA key-vault ECC test hooks (`tsra_test_hooks_cdma_ecc_err` with
/// `bulk_crypto`).
const TEST_CAP_CDMA_ECC_TEST_HOOKS: u32 = 1 << 2;

/// Test capabilities of this build.
const fn capabilities() -> u32 {
    let mut caps = 0;
    if cfg!(feature = "tsra_test_hooks") {
        caps |= TEST_CAP_TSRA_TEST_HOOKS;
    }
    if cfg!(feature = "fips_validation_hooks") {
        caps |= TEST_CAP_FIPS_VALIDATION_HOOKS;
    }
    if cfg!(all(
        feature = "bulk_crypto",
        feature = "tsra_test_hooks_cdma_ecc_err"
    )) {
        caps |= TEST_CAP_CDMA_ECC_TEST_HOOKS;
    }
    caps
}

/// Validate the empty payload and answer with this build's capabilities.
pub(super) fn dispatch<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
    decoder: &mut MborDecoder<'_>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<&'p HsmDmaBuf> {
    expect_empty_payload(decoder, request_field_count, request_len)?;
    encode_result(pal, io, hdr, Some(capabilities()))
}
