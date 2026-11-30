// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Decode and execute `TestAction::TriggerGdmaError`.
//!
//! The handler arms a GDMA error and replies with success. The next GDMA
//! transfer, normally this command's own reply DMA, hits the error:
//!
//! - `DataStructure`: the next host-bound SQ entry gets a zero destination
//!   length with the length-mismatch check enabled. Admin logs it and
//!   continues; the failed transfer is reported to the host.
//! - `DataAccess`, `DeliveryQueue`, `CompletionQueue`: a data-path error.
//!   Admin resets the GDMA and reports a crash, and the SP recovers the
//!   device.
//!
//! Unknown error types return [`HsmError::InvalidArg`]. The wire enum and
//! request map mirror the host test-hooks definitions locally so the PAL
//! remains independent of the host crate.

use open_enum::open_enum;
use tsra_fw_ddi_mbor::MborDecoder;
use tsra_fw_ddi_mbor_derive::Ddi;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_uno_drivers_gdma::GdmaErrorInjection;
use tsra_fw_uno_drivers_gdma::inject_error;
use tsra_fw_uno_trace::tracing::*;

use super::common::ReqHdr;
use super::common::impl_open_enum_mbor;
use super::test_action::decode_payload;
use super::test_action::encode_success;
use crate::UnoHsmIo;
use crate::pal::UnoHsmPal;

/// On-wire GDMA error type, matching the host `DdiTestActionGDMAErrorType`.
#[open_enum]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u32)]
enum DdiTestActionGdmaErrorType {
    /// Data-structure error.
    DataStructure = 1,
    /// Data-access error.
    DataAccess = 2,
    /// Delivery Queue error.
    DeliveryQueue = 3,
    /// Completion Queue error.
    CompletionQueue = 4,
}

impl_open_enum_mbor!(DdiTestActionGdmaErrorType);

/// Wire request for `TestAction::TriggerGdmaError`, mirroring the host
/// `DdiTestActionGdmaErrorReqInfo`.
#[derive(Debug, Ddi)]
#[ddi(map)]
struct DdiTestActionGdmaErrorReqInfo {
    /// Requested GDMA error type.
    #[ddi(id = 1)]
    gdma_error_type: DdiTestActionGdmaErrorType,
}

/// Decode, validate, and execute `TestAction::TriggerGdmaError`.
pub(super) fn dispatch<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
    decoder: &mut MborDecoder<'_>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<&'p HsmDmaBuf> {
    let request: DdiTestActionGdmaErrorReqInfo =
        decode_payload(decoder, request_field_count, request_len)?;
    let injection = match request.gdma_error_type {
        DdiTestActionGdmaErrorType::DataStructure => GdmaErrorInjection::DataStructure,
        DdiTestActionGdmaErrorType::DataAccess => GdmaErrorInjection::DataAccess,
        DdiTestActionGdmaErrorType::DeliveryQueue => GdmaErrorInjection::DeliveryQueue,
        DdiTestActionGdmaErrorType::CompletionQueue => GdmaErrorInjection::CompletionQueue,
        _ => return Err(HsmError::InvalidArg),
    };

    // Encode the reply before arming, so nothing between the injection and
    // the reply DMA can consume it.
    let resp = encode_success(pal, io, hdr)?;
    info!(
        "test_hooks",
        "TriggerGdmaError type {}", request.gdma_error_type.0
    );
    inject_error(injection);
    Ok(resp)
}
