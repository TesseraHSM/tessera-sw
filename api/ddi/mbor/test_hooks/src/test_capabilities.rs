// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TestCapabilities`: report which test-only firmware features an image has.
//!
//! Every firmware image answers this opcode, production images included (with
//! no bits set), so a test can tell a production image from a test image
//! without relying on another command failing with `UnsupportedCmd`. Unlike
//! `TestAction`, it is sessionless, so a test can query it before opening any
//! session.

use pastey::paste;
use tsra_ddi_mbor_codec::*;
use tsra_ddi_mbor_derive::Ddi;
use tsra_ddi_mbor_types::*;

/// Opcode for [`DdiTestCapabilitiesCmdReq`], claimed by platform dispatch.
pub const DDI_OP_TEST_CAPABILITIES: DdiOp = DdiOp::TestCapabilities;

/// Firmware built with Tessera test hooks (`tsra_test_hooks`): `TestAction`
/// crash, ECC, GDMA and credential actions.
pub const TEST_CAP_TSRA_TEST_HOOKS: u32 = 1 << 0;

/// Firmware built with FIPS validation hooks (`fips_validation_hooks`):
/// `GetPrivKey`, `RawKeyImport`, `GetRng` and `ForcePkaInstance`.
pub const TEST_CAP_FIPS_VALIDATION_HOOKS: u32 = 1 << 1;

/// `TestCapabilities` request data (empty).
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
#[derive(Debug, Ddi)]
#[ddi(map)]
pub struct DdiTestCapabilitiesReq {}

/// `TestCapabilities` response data.
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
#[derive(Debug, Ddi)]
#[ddi(map)]
pub struct DdiTestCapabilitiesResp {
    /// Bitmap of `TEST_CAP_*` bits; 0 for a production image. Unassigned
    /// bits are reserved and zero.
    #[ddi(id = 1)]
    pub caps: u32,
}

ddi_op_req_resp!(DdiTestCapabilities);

fn test_capabilities_req() -> DdiTestCapabilitiesCmdReq {
    DdiTestCapabilitiesCmdReq {
        hdr: DdiReqHdr {
            op: DDI_OP_TEST_CAPABILITIES,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiTestCapabilitiesReq {},
        ext: None,
    }
}

/// Query the test capabilities of the firmware on `dev`. Needs no session.
/// Returns the `TEST_CAP_*` bitmap.
pub fn helper_test_capabilities(
    dev: &<tsra_ddi::TsraDdi as tsra_ddi::Ddi>::Dev,
) -> tsra_ddi::DdiResult<u32> {
    use tsra_ddi::DdiDev;

    dev.exec_op_mbor(&test_capabilities_req(), &mut None)
        .map(|resp| resp.data.caps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_is_sessionless_capabilities_opcode() {
        let req = test_capabilities_req();
        assert_eq!(req.get_opcode(), DdiOp(2009));
        assert_eq!(req.get_session_id(), None);
        assert_eq!(
            SessionControlKind::from(req.get_opcode()),
            SessionControlKind::NoSession
        );
    }
}
