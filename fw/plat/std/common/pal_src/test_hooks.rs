// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Test-only DDI commands of the std/emulator PAL, reached through the
//! [`HsmCustomDispatch`] PAL hook.
//!
//! Built only with this crate's `tsra_test_hooks` feature, like the Uno
//! PAL's test hooks; without it the PAL claims no opcode and answers every
//! `TestAction`, `TestCapabilities` included, with `UnsupportedCmd`, as a
//! production image does. These mirror the Uno PAL's test hooks on the wire
//! and claim strictly by opcode, so a core command that returns
//! `UnsupportedCmd` is never shadowed. Only `TestAction` (`DdiOp` 2004) is
//! claimed, and of its actions only:
//!
//! - `TestCapabilities` (action 28), which reports only the
//!   `ClearMaskedBkBoot` capability bit in the response `result`, since that
//!   is the only other action implemented here.
//! - `ClearMaskedBkBoot` (action 29).
//!
//! Every other action is rejected with `UnsupportedCmd`, as an action the
//! firmware does not implement is on Uno.
//!
//! As on Uno, `TestAction` is an in-session command: the core validates the
//! session before it offers an unknown MBOR opcode to the hook.

use tsra_fw_ddi_mbor::MborDecode;
use tsra_fw_ddi_mbor::MborDecoder;
use tsra_fw_ddi_mbor::MborEncode;
use tsra_fw_ddi_mbor::MborEncoder;
use tsra_fw_ddi_mbor::MborMap;
use tsra_fw_ddi_mbor_derive::Ddi;

use super::*;
use crate::StdHsmIo;
use crate::StdHsmPal;

/// `DdiOp::TestAction`.
const DDI_OP_TEST_ACTION: u32 = 2004;

/// `DdiTestAction::TestCapabilities`.
const TEST_ACTION_TEST_CAPABILITIES: u32 = 28;

/// `DdiTestAction::ClearMaskedBkBoot`.
const TEST_ACTION_CLEAR_MASKED_BK_BOOT: u32 = 29;

/// `ClearMaskedBkBoot` capability bit.
const TEST_CAP_CLEAR_MASKED_BK_BOOT: u32 = 1 << 2;

/// `DdiStatus::Success`.
const DDI_STATUS_SUCCESS: u32 = 0;

/// Mirrors the core's `DdiApiRev`.
#[derive(Debug, Ddi, Clone, Copy)]
#[ddi(map)]
struct ApiRev {
    /// Major API revision.
    #[ddi(id = 1)]
    major: u32,
    /// Minor API revision.
    #[ddi(id = 2)]
    minor: u32,
}

/// The request header, mirroring the core's `DdiReqHdr` on the wire.
#[derive(Debug, Ddi)]
#[ddi(map)]
struct ReqHdr {
    /// API revision, echoed in the response.
    #[ddi(id = 1)]
    rev: Option<ApiRev>,
    /// Opcode.
    #[ddi(id = 2)]
    op: u32,
    /// Session id, if any.
    #[ddi(id = 3)]
    sess_id: Option<u16>,
}

/// The response header, mirroring the core's `DdiRespHdr` on the wire.
#[derive(Debug, Ddi)]
#[ddi(map)]
struct RespHdr {
    /// API revision.
    #[ddi(id = 1)]
    rev: Option<ApiRev>,
    /// Opcode.
    #[ddi(id = 2)]
    op: u32,
    /// Session id, if any.
    #[ddi(id = 3)]
    sess_id: Option<u16>,
    /// Status.
    #[ddi(id = 4)]
    status: u32,
    /// Whether the operation was FIPS approved.
    #[ddi(id = 5)]
    fips_approved: bool,
}

/// `TestAction` response data.
#[derive(Debug, Ddi)]
#[ddi(map)]
struct TestActionResp {
    /// Optional action-specific result.
    #[ddi(id = 1)]
    result: Option<u32>,
}

/// Route an MBOR request the core did not claim.
///
/// Returns [`HsmError::UnsupportedCmd`] for any opcode or action not
/// handled here, and [`HsmError::DdiDecodeFailed`] for a claimed request
/// that is malformed.
pub(crate) async fn mbor_dispatch<'p>(
    pal: &'p StdHsmPal,
    io: &StdHsmIo,
    req: &mut HsmDmaBuf,
) -> HsmResult<&'p HsmDmaBuf> {
    let request_len = req.len();
    let mut decoder = MborDecoder::new(req);

    let envelope = MborMap::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if envelope.0 != 2 || u8::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)? != 0
    {
        return Err(HsmError::DdiDecodeFailed);
    }
    let hdr = ReqHdr::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if hdr.op != DDI_OP_TEST_ACTION {
        return Err(HsmError::UnsupportedCmd);
    }
    if u8::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)? != 1 {
        return Err(HsmError::DdiDecodeFailed);
    }

    // `TestAction`: `{1: action, 2: payload}`.
    let fields = MborMap::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if fields.0 != 2 || u8::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)? != 1 {
        return Err(HsmError::DdiDecodeFailed);
    }
    let action = u32::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if action != TEST_ACTION_TEST_CAPABILITIES && action != TEST_ACTION_CLEAR_MASKED_BK_BOOT {
        return Err(HsmError::UnsupportedCmd);
    }

    // Both actions are parameterless: `2: bytes()`, with nothing after it.
    if u8::mbor_decode(&mut decoder).map_err(|_| HsmError::DdiDecodeFailed)? != 2 {
        return Err(HsmError::DdiDecodeFailed);
    }
    let (_pad, payload) = decoder
        .decode_byte_slice()
        .map_err(|_| HsmError::DdiDecodeFailed)?;
    if !payload.is_empty() || decoder.position() != request_len {
        return Err(HsmError::DdiDecodeFailed);
    }

    if action == TEST_ACTION_TEST_CAPABILITIES {
        return encode_result(pal, io, &hdr, Some(TEST_CAP_CLEAR_MASKED_BK_BOOT));
    }

    // Leave the partition as the security processor rebuilds it after an
    // update from another firmware family: without a `Masked_BK_BOOT`.
    let _lock = pal.partition_lock(io).await?;
    let resp = encode_result(pal, io, &hdr, None)?;
    pal.part_prop_clear(io, HsmPartPropId::MASKED_BK_BOOT)?;
    Ok(resp)
}

/// Encode a successful `TestAction` response `{0: hdr, 1: {1: result}}`
/// echoing the request header.
fn encode_result<'p>(
    pal: &'p StdHsmPal,
    io: &StdHsmIo,
    hdr: &ReqHdr,
    result: Option<u32>,
) -> HsmResult<&'p HsmDmaBuf> {
    let data = TestActionResp { result };
    let resp_hdr = RespHdr {
        rev: hdr.rev,
        op: hdr.op,
        sess_id: hdr.sess_id,
        status: DDI_STATUS_SUCCESS,
        fips_approved: false,
    };
    let resp = pal.dma_alloc_var(io, |buf| {
        let mut encoder = MborEncoder::new(buf);
        MborMap(2).mbor_encode(&mut encoder)?;
        0u8.mbor_encode(&mut encoder)?;
        resp_hdr.mbor_encode(&mut encoder)?;
        1u8.mbor_encode(&mut encoder)?;
        data.mbor_encode(&mut encoder)?;
        Ok(encoder.position())
    })?;
    Ok(resp)
}
