// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host-visible completion status codes.

use tsra_fw_hsm_pal_traits::HsmError;

/// Host-visible CQE status codes.
pub struct HostStatus;

impl HostStatus {
    /// Success.
    pub const SUCCESS: u16 = 0x000;

    /// Unknown command opcode.
    pub const INVALID_COMMAND_OPCODE: u16 = 0x001;

    /// Malformed command field.
    pub const INVALID_FIELD_IN_COMMAND: u16 = 0x002;

    /// Internal firmware error.
    pub const INTERNAL_ERROR: u16 = 0x007;

    /// Unsupported PSDT (PRP/SGL selector).
    pub const INVALID_PSDT: u16 = 0x0C0;

    /// Invalid source length.
    pub const INVALID_SRC_LEN: u16 = 0x0C1;

    /// Invalid destination length.
    pub const INVALID_DST_LEN: u16 = 0x0C2;

    /// Invalid source PRP.
    pub const INVALID_SRC_PRP: u16 = 0x0C3;

    /// Invalid destination PRP.
    pub const INVALID_DST_PRP: u16 = 0x0C4;

    /// Host transfer failed.
    pub const DMA_TXN_ERROR: u16 = 0x0C6;

    /// Request header failed to decode.
    pub const REQ_HDR_DECODE_ERR: u16 = 0x0C8;

    /// Request buffers could not be allocated.
    pub const ALLOC_ERR: u16 = 0x0C9;

    /// Invalid out-of-band length.
    pub const INVALID_OOB_LEN: u16 = 0x0CA;

    /// Invalid out-of-band pointer.
    pub const INVALID_OOB_PRP: u16 = 0x0CB;

    /// Secure-channel transport failure: the request failed GCM
    /// authentication, or the session has no transport keys.
    pub const SESSION_TRANSPORT_ERR: u16 = 0x0CC;
    /// Allocated session lost its channel keys and requires a fresh handshake.
    pub const SESSION_NEEDS_RENEGOTIATION: u16 = 0x0CD;

    /// First reserved resiliency completion: retry (`0x0D0..=0x0D4`).
    ///
    /// The reserved completions mirror the reserved resiliency
    /// [`HsmError`] statuses at the same offset (see
    /// [`HsmError::resiliency_reserved_offset`]): retry `0x0D0`, reopen
    /// session `0x0D8`, restore partition `0x0E0`, restore key `0x0E8` and
    /// aborted `0x0F0`, five each. Firmware emits none of them yet; hosts
    /// already map them to the category's recovery.
    pub const RESILIENCY_RETRY: u16 = 0x0D0;
    /// First reserved resiliency completion: reopen session (`0x0D8..=0x0DC`).
    pub const RESILIENCY_REOPEN_SESSION: u16 = 0x0D8;
    /// First reserved resiliency completion: restore partition (`0x0E0..=0x0E4`).
    pub const RESILIENCY_RESTORE_PARTITION: u16 = 0x0E0;
    /// First reserved resiliency completion: restore key (`0x0E8..=0x0EC`).
    pub const RESILIENCY_RESTORE_KEY: u16 = 0x0E8;
    /// First reserved resiliency completion: aborted (`0x0F0..=0x0F4`).
    pub const RESILIENCY_ABORTED: u16 = 0x0F0;
}

/// Maps `err` to its host-visible CQE status.
pub const fn host_status(err: HsmError) -> u16 {
    match err {
        HsmError::UnsupportedCmd | HsmError::IoChannelUnknownOp => {
            HostStatus::INVALID_COMMAND_OPCODE
        }
        HsmError::SqeInvalidPsdt => HostStatus::INVALID_PSDT,
        HsmError::IoChannelInvalidSrcLen => HostStatus::INVALID_SRC_LEN,
        HsmError::IoChannelInvalidDstLen => HostStatus::INVALID_DST_LEN,
        HsmError::IoChannelInvalidSrcAlignment => HostStatus::INVALID_SRC_PRP,
        HsmError::IoChannelInvalidDstAlignment => HostStatus::INVALID_DST_PRP,
        HsmError::IoChannelInvalidOobLen => HostStatus::INVALID_OOB_LEN,
        HsmError::IoChannelInvalidOobAlignment => HostStatus::INVALID_OOB_PRP,
        HsmError::NotEnoughSpace => HostStatus::ALLOC_ERR,
        HsmError::FailedToStartDmaTransaction => HostStatus::DMA_TXN_ERROR,
        HsmError::DdiDecodeFailed => HostStatus::REQ_HDR_DECODE_ERR,
        HsmError::InvalidArg => HostStatus::INVALID_FIELD_IN_COMMAND,
        HsmError::SessionTransportError => HostStatus::SESSION_TRANSPORT_ERR,
        HsmError::SessionNeedsRenegotiation => HostStatus::SESSION_NEEDS_RENEGOTIATION,
        _ => match err.resiliency_reserved_offset() {
            // The offset is below 40, so the cast cannot truncate.
            Some(offset) => HostStatus::RESILIENCY_RETRY + offset as u16,
            None => HostStatus::INTERNAL_ERROR,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_resiliency_statuses_keep_their_offset_as_completions() {
        for (first, completion) in [
            (HsmError::ResiliencyRetry1, HostStatus::RESILIENCY_RETRY),
            (
                HsmError::ResiliencyReopenSession1,
                HostStatus::RESILIENCY_REOPEN_SESSION,
            ),
            (
                HsmError::ResiliencyRestorePartition1,
                HostStatus::RESILIENCY_RESTORE_PARTITION,
            ),
            (
                HsmError::ResiliencyRestoreKey1,
                HostStatus::RESILIENCY_RESTORE_KEY,
            ),
            (HsmError::ResiliencyAborted1, HostStatus::RESILIENCY_ABORTED),
        ] {
            for index in 0..5 {
                let err = HsmError::from(u32::from(first) + index);
                assert_eq!(host_status(err), completion + index as u16, "{err:?}");
            }
        }
    }

    #[test]
    fn unreserved_statuses_keep_their_completions() {
        assert_eq!(
            host_status(HsmError::SessionNeedsRenegotiation),
            HostStatus::SESSION_NEEDS_RENEGOTIATION
        );
        assert_eq!(
            host_status(HsmError::from(0x08700205)),
            HostStatus::INTERNAL_ERROR
        );
        assert_eq!(
            host_status(HsmError::PskChangeAlreadyUsed),
            HostStatus::INTERNAL_ERROR
        );
    }
}
