// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Clear the partition's `Masked_BK_BOOT`.
//!
//! Leaves the partition as the security processor rebuilds it after an
//! update from another firmware family: allocated, with resources and an
//! identity, but without a `Masked_BK_BOOT`. The next Enable or NSSR must
//! create one before the partition serves a session again.

use tsra_fw_ddi_mbor::MborDecoder;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmPartPropId;
use tsra_fw_hsm_pal_traits::HsmPartitionLock;
use tsra_fw_hsm_pal_traits::HsmPartitionManager;
use tsra_fw_hsm_pal_traits::HsmResult;

use super::common::ReqHdr;
use super::test_action::encode_success;
use super::test_action::expect_empty_payload;
use crate::UnoHsmIo;
use crate::pal::UnoHsmPal;

/// Validate and execute `TestAction::ClearMaskedBkBoot`.
pub(super) async fn dispatch<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
    decoder: &mut MborDecoder<'_>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<&'p HsmDmaBuf> {
    expect_empty_payload(decoder, request_field_count, request_len)?;
    execute(pal, io, hdr).await
}

async fn execute<'p>(pal: &'p UnoHsmPal, io: &UnoHsmIo, hdr: &ReqHdr) -> HsmResult<&'p HsmDmaBuf> {
    // Serialize with the in-partition commands that read `Masked_BK_BOOT`
    // under this lock (`EstablishCredential`, `InitBk3`, `OpenSession`).
    let _lock = pal.partition_lock(io).await?;

    // Prepare the response before clearing so an allocation or encoding
    // failure cannot clear the key and return an error.
    let resp = encode_success(pal, io, hdr)?;
    pal.part_prop_clear(io, HsmPartPropId::MASKED_BK_BOOT)?;
    Ok(resp)
}
