// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TestAction` (`DdiOp` 2004) action router.
//!
//! The request data has the stable `{1: action, 2: payload}` shape.
//! This module decodes the action ID and routes the remaining data to the
//! action-specific module that owns its validation and behavior.
//! DDI MBOR uses canonical ascending field-ID order, matching the generated
//! `#[ddi(map)]` codecs, so field `1` precedes field `2`.

use tsra_fw_ddi_mbor::MborDecode;
use tsra_fw_ddi_mbor::MborDecoder;
use tsra_fw_ddi_mbor::MborMap;
use tsra_fw_ddi_mbor_derive::Ddi;
use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;

#[cfg(feature = "tsra_test_hooks")]
use super::clear_user_credentials;
use super::common::ReqHdr;
use super::common::encode_resp;
use super::common::success_hdr;
#[cfg(feature = "fips_validation_hooks")]
use super::get_priv_key;
#[cfg(feature = "fips_validation_hooks")]
use super::get_rng;
#[cfg(feature = "tsra_test_hooks")]
use super::negative_self_test;
#[cfg(feature = "fips_validation_hooks")]
use super::raw_key_import;
use super::test_capabilities;
#[cfg(feature = "tsra_test_hooks")]
use super::trigger_crash;
#[cfg(feature = "tsra_test_hooks")]
use super::trigger_ecc_error;
#[cfg(feature = "tsra_test_hooks")]
use super::trigger_gdma_error;
use crate::UnoHsmIo;
use crate::pal::UnoHsmPal;

/// Maximum encoded size of one action-specific opaque payload.
///
/// This must match the host test-hooks `TEST_ACTION_PAYLOAD_MAX`.
pub(super) const TEST_ACTION_PAYLOAD_MAX: usize = 3584;

/// The response data shared by `TestAction` variants.
#[derive(Debug, Ddi)]
#[ddi(map)]
struct DdiTestActionResp {
    /// Optional action-specific result.
    #[ddi(id = 1)]
    result: Option<u32>,
}

/// Test actions implemented by the Uno PAL.
///
/// Only actions with a compiled handler belong here. Unknown and
/// unimplemented action IDs remain indistinguishable and return
/// [`HsmError::UnsupportedCmd`].
#[derive(Debug, Copy, Clone)]
#[repr(u32)]
enum SupportedTestAction {
    /// Run a periodic CAST now; it fails only with `fips_validation_hooks`.
    #[cfg(feature = "tsra_test_hooks")]
    ExecuteNegativeSelfTest = 9,
    /// Inject a crash into the HSM/Admin/FP cores.
    #[cfg(feature = "tsra_test_hooks")]
    TriggerCrash = 8,
    /// Inject a TCM double-bit ECC error.
    #[cfg(feature = "tsra_test_hooks")]
    TriggerEccError = 16,
    /// Clear the partition's stored user credential.
    #[cfg(feature = "tsra_test_hooks")]
    ClearUserCredentials = 18,
    /// Inject a GDMA error into the next transfer.
    #[cfg(feature = "tsra_test_hooks")]
    TriggerGdmaError = 21,
    /// Read back private key material.
    #[cfg(feature = "fips_validation_hooks")]
    GetPrivKey = 25,
    /// Import raw key material.
    #[cfg(feature = "fips_validation_hooks")]
    RawKeyImport = 26,
    /// Generate random bytes for validation.
    #[cfg(feature = "fips_validation_hooks")]
    GetRng = 27,
    /// Report which hook features this image has.
    TestCapabilities = 28,
}

/// Decoded action and field count from the outer TestAction request map.
#[derive(Debug, Copy, Clone)]
struct TestActionSelector {
    /// Action implemented by this firmware.
    action: SupportedTestAction,
    /// Number of fields in the outer TestAction request map.
    request_field_count: u8,
}

impl TryFrom<u32> for SupportedTestAction {
    type Error = HsmError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        #[cfg(feature = "tsra_test_hooks")]
        if value == Self::ExecuteNegativeSelfTest as u32 {
            return Ok(Self::ExecuteNegativeSelfTest);
        }
        #[cfg(feature = "tsra_test_hooks")]
        if value == Self::TriggerCrash as u32 {
            return Ok(Self::TriggerCrash);
        }
        #[cfg(feature = "tsra_test_hooks")]
        if value == Self::TriggerEccError as u32 {
            return Ok(Self::TriggerEccError);
        }
        #[cfg(feature = "tsra_test_hooks")]
        if value == Self::ClearUserCredentials as u32 {
            return Ok(Self::ClearUserCredentials);
        }
        #[cfg(feature = "tsra_test_hooks")]
        if value == Self::TriggerGdmaError as u32 {
            return Ok(Self::TriggerGdmaError);
        }
        #[cfg(feature = "fips_validation_hooks")]
        if value == Self::GetPrivKey as u32 {
            return Ok(Self::GetPrivKey);
        }
        #[cfg(feature = "fips_validation_hooks")]
        if value == Self::RawKeyImport as u32 {
            return Ok(Self::RawKeyImport);
        }
        #[cfg(feature = "fips_validation_hooks")]
        if value == Self::GetRng as u32 {
            return Ok(Self::GetRng);
        }
        if value == Self::TestCapabilities as u32 {
            return Ok(Self::TestCapabilities);
        }
        Err(HsmError::UnsupportedCmd)
    }
}

/// Decode the action selector and route the action-specific request.
pub(super) async fn dispatch<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
    decoder: &mut MborDecoder<'_>,
    request_len: usize,
) -> HsmResult<&'p HsmDmaBuf> {
    let selector = decode_action_selector(decoder)?;

    match selector.action {
        #[cfg(feature = "tsra_test_hooks")]
        SupportedTestAction::ExecuteNegativeSelfTest => {
            negative_self_test::dispatch(
                pal,
                io,
                hdr,
                decoder,
                selector.request_field_count,
                request_len,
            )
            .await
        }
        #[cfg(feature = "tsra_test_hooks")]
        SupportedTestAction::ClearUserCredentials => {
            clear_user_credentials::dispatch(
                pal,
                io,
                hdr,
                decoder,
                selector.request_field_count,
                request_len,
            )
            .await
        }
        #[cfg(feature = "tsra_test_hooks")]
        SupportedTestAction::TriggerCrash => {
            trigger_crash::dispatch(pal, decoder, selector.request_field_count, request_len)
                .await
                .map(|never| match never {})
        }
        #[cfg(feature = "tsra_test_hooks")]
        SupportedTestAction::TriggerEccError => {
            trigger_ecc_error::dispatch(
                pal,
                io,
                hdr,
                decoder,
                selector.request_field_count,
                request_len,
            )
            .await
        }
        #[cfg(feature = "tsra_test_hooks")]
        SupportedTestAction::TriggerGdmaError => trigger_gdma_error::dispatch(
            pal,
            io,
            hdr,
            decoder,
            selector.request_field_count,
            request_len,
        ),
        #[cfg(feature = "fips_validation_hooks")]
        SupportedTestAction::GetPrivKey => {
            let payload = decode_payload_bytes(decoder, selector.request_field_count, request_len)?;
            let payload_len = payload.len();
            let mut payload_decoder = MborDecoder::new(payload);
            get_priv_key::dispatch(pal, io, hdr, &mut payload_decoder, payload_len)
        }
        #[cfg(feature = "fips_validation_hooks")]
        SupportedTestAction::RawKeyImport => {
            let payload = decode_payload_bytes(decoder, selector.request_field_count, request_len)?;
            let payload_len = payload.len();
            let mut payload_decoder = MborDecoder::new(payload);
            raw_key_import::dispatch(pal, io, hdr, &mut payload_decoder, payload_len).await
        }
        #[cfg(feature = "fips_validation_hooks")]
        SupportedTestAction::GetRng => {
            let payload = decode_payload_bytes(decoder, selector.request_field_count, request_len)?;
            let payload_len = payload.len();
            let mut payload_decoder = MborDecoder::new(payload);
            get_rng::dispatch(pal, io, hdr, &mut payload_decoder, payload_len)
        }
        SupportedTestAction::TestCapabilities => test_capabilities::dispatch(
            pal,
            io,
            hdr,
            decoder,
            selector.request_field_count,
            request_len,
        ),
    }
}

fn decode_action_selector(decoder: &mut MborDecoder<'_>) -> HsmResult<TestActionSelector> {
    let request_map = MborMap::mbor_decode(decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if request_map.0 != 2 {
        return Err(HsmError::DdiDecodeFailed);
    }

    let action_key = u8::mbor_decode(decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if action_key != 1 {
        return Err(HsmError::DdiDecodeFailed);
    }
    let action = u32::mbor_decode(decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    let action = SupportedTestAction::try_from(action)?;

    Ok(TestActionSelector {
        action,
        request_field_count: request_map.0,
    })
}

/// Decode the opaque payload for a parameterized action.
///
/// Validates the shared outer `{1: action, 2: payload}` request shape,
/// enforces the payload bound, and requires complete consumption of both
/// the outer request and the nested MBOR payload.
#[cfg(feature = "tsra_test_hooks")]
pub(super) fn decode_payload<'a, T>(
    decoder: &mut MborDecoder<'a>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<T>
where
    T: MborDecode<'a>,
{
    let payload = decode_payload_bytes(decoder, request_field_count, request_len)?;

    let payload_len = payload.len();
    let mut payload_decoder = MborDecoder::new(payload);
    let request = T::mbor_decode(&mut payload_decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if payload_decoder.position() != payload_len {
        return Err(HsmError::DdiDecodeFailed);
    }

    Ok(request)
}

/// Validate the request shape for a parameterless action.
///
/// Parameterless actions contain `{1: action, 2: bytes()}` and must carry an
/// empty payload with no trailing outer bytes.
pub(super) fn expect_empty_payload(
    decoder: &mut MborDecoder<'_>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<()> {
    let payload = decode_payload_bytes(decoder, request_field_count, request_len)?;
    if !payload.is_empty() {
        return Err(HsmError::DdiDecodeFailed);
    }

    Ok(())
}

fn decode_payload_bytes<'a>(
    decoder: &mut MborDecoder<'a>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<&'a mut HsmDmaBuf> {
    if request_field_count != 2 {
        return Err(HsmError::DdiDecodeFailed);
    }

    let payload_field_id = u8::mbor_decode(decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if payload_field_id != 2 {
        return Err(HsmError::DdiDecodeFailed);
    }

    let (_pad, payload) = decoder
        .decode_byte_slice()
        .map_err(|_| HsmError::DdiDecodeFailed)?;
    if payload.len() > TEST_ACTION_PAYLOAD_MAX || decoder.position() != request_len {
        return Err(HsmError::DdiDecodeFailed);
    }

    Ok(payload)
}

/// Encode a successful action response with no action-specific result.
#[cfg(feature = "tsra_test_hooks")]
pub(super) fn encode_success<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
) -> HsmResult<&'p HsmDmaBuf> {
    encode_result(pal, io, hdr, None)
}

/// Encode a successful action response carrying `result`.
pub(super) fn encode_result<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
    result: Option<u32>,
) -> HsmResult<&'p HsmDmaBuf> {
    let resp = pal.dma_alloc_var(io, |buf| {
        encode_resp(
            &success_hdr(hdr, hdr.sess_id),
            &DdiTestActionResp { result },
            buf,
        )
    })?;
    Ok(resp)
}
