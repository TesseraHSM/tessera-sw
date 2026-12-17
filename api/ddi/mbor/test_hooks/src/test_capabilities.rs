// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TestCapabilities`: report which test-only firmware features an image has.
//!
//! It is a `TestAction` sub-action ([`DdiTestAction::TestCapabilities`]), so
//! it needs an open session. Firmware built with either hook feature answers
//! with a `TEST_CAP_*` bitmap in the response `result`. A production image
//! has no `TestAction` and answers `UnsupportedCmd`.

use tsra_ddi_mbor_types::MborError;

use crate::helper_test_action_cmd;
#[cfg(doc)]
use crate::DdiTestAction;
use crate::TestActionRequest;

/// Firmware built with Tessera test hooks (`tsra_test_hooks`): `TestAction`
/// crash, ECC, GDMA and credential actions.
pub const TEST_CAP_TSRA_TEST_HOOKS: u32 = 1 << 0;

/// Firmware built with FIPS validation hooks (`fips_validation_hooks`):
/// `GetPrivKey`, `RawKeyImport` and `GetRng`.
pub const TEST_CAP_FIPS_VALIDATION_HOOKS: u32 = 1 << 1;

/// Firmware that implements the `ClearMaskedBkBoot` `TestAction`: Uno built
/// with `tsra_test_hooks` (which also reports [`TEST_CAP_TSRA_TEST_HOOKS`]),
/// and the socket simulator built with its `tsra_test_hooks` feature. Apart
/// from `TestCapabilities`, the simulator implements no other test action, so
/// it reports only this bit.
pub const TEST_CAP_CLEAR_MASKED_BK_BOOT: u32 = 1 << 2;

/// Query the test capabilities of the firmware on `dev`, on the open session
/// `session_id`. Returns the `TEST_CAP_*` bitmap; a production image answers
/// `UnsupportedCmd`.
pub fn helper_test_capabilities(
    dev: &<tsra_ddi::TsraDdi as tsra_ddi::Ddi>::Dev,
    session_id: u16,
) -> tsra_ddi::DdiResult<u32> {
    let resp = helper_test_action_cmd(dev, session_id, TestActionRequest::TestCapabilities)?;
    resp.data
        .result
        .ok_or(tsra_ddi::DdiError::MborError(MborError::DecodeError))
}
