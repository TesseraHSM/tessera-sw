// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Wire envelope shared by the below-PAL test-hook commands.
//!
//! Every test-hook request and response is the MBOR map `{0: hdr, 1: data}`,
//! where `hdr` mirrors the core's `DdiReqHdr` / `DdiRespHdr` field-for-field.
//! The header types and the response helpers live here so each opcode
//! handler decodes the same envelope and encodes the same reply; the
//! router in [`super`] reads the request envelope once and hands the
//! request data to the matching handler.
//!
//! The types are redeclared rather than imported from the core DDI crate on
//! purpose: nothing about a test-only command may reach a crate above the PAL,
//! so the core types crate must not gain a test opcode and this crate must not
//! be the reason a crate above the PAL grows a dependency or a feature.
//!
//! [`DdiTestActionSocCpuId`] lives here because several `TestAction` payloads
//! name a target core.

#[cfg(feature = "tsra_test_hooks")]
use open_enum::open_enum;
use tsra_fw_ddi_mbor::MborEncode;
use tsra_fw_ddi_mbor::MborEncoder;
use tsra_fw_ddi_mbor::MborMap;
use tsra_fw_ddi_mbor_derive::Ddi;
use tsra_fw_hsm_pal_traits::HsmResult;

/// `DdiStatus::Success`.
pub(super) const DDI_STATUS_SUCCESS: u32 = 0;

/// Implement the firmware MBOR traits for a `#[repr(u32)]` open enum.
///
/// Open-enum values are encoded as their `u32` discriminants. Implementing
/// the traits locally lets request maps keep typed fields without depending
/// on the host codec or a core-owned test-hook type.
#[cfg(feature = "tsra_test_hooks")]
macro_rules! impl_open_enum_mbor {
    ($ty:ty) => {
        impl<'a> ::tsra_fw_ddi_mbor::MborDecode<'a> for $ty {
            fn mbor_decode(
                decoder: &mut ::tsra_fw_ddi_mbor::MborDecoder<'a>,
            ) -> Result<Self, ::tsra_fw_ddi_mbor::MborDecodeError> {
                Ok(Self(<u32 as ::tsra_fw_ddi_mbor::MborDecode>::mbor_decode(
                    decoder,
                )?))
            }
        }

        impl ::tsra_fw_ddi_mbor::MborEncode for $ty {
            fn mbor_encode(
                &self,
                encoder: &mut ::tsra_fw_ddi_mbor::MborEncoder<'_>,
            ) -> Result<(), ::tsra_fw_ddi_mbor::MborEncodeError> {
                ::tsra_fw_ddi_mbor::MborEncode::mbor_encode(&self.0, encoder)
            }
        }

        impl ::tsra_fw_ddi_mbor::MborLen for $ty {
            fn mbor_len(&self, acc: &mut ::tsra_fw_ddi_mbor::MborLenAccumulator) {
                ::tsra_fw_ddi_mbor::MborLen::mbor_len(&self.0, acc);
            }
        }
    };
}
#[cfg(feature = "tsra_test_hooks")]
pub(super) use impl_open_enum_mbor;

/// On-wire target processor, matching the host `DdiTestActionSocCpuId`.
#[cfg(feature = "tsra_test_hooks")]
#[open_enum]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u32)]
pub(super) enum DdiTestActionSocCpuId {
    /// Admin core.
    Admin = 0,
    /// HSM core.
    Hsm = 1,
    /// Fast-path core 0.
    Fp0 = 2,
    /// Fast-path core 1.
    Fp1 = 3,
    /// Fast-path core 2.
    Fp2 = 4,
}

#[cfg(feature = "tsra_test_hooks")]
impl_open_enum_mbor!(DdiTestActionSocCpuId);

/// Mirrors the core's `DdiApiRev`.
#[derive(Debug, Ddi, Clone, Copy)]
#[ddi(map)]
pub(super) struct ApiRev {
    /// Major API revision.
    #[ddi(id = 1)]
    pub(super) major: u32,
    /// Minor API revision.
    #[ddi(id = 2)]
    pub(super) minor: u32,
}

/// The request header, mirroring the core's `DdiReqHdr` on the wire.
#[derive(Debug, Ddi)]
#[ddi(map)]
pub(super) struct ReqHdr {
    /// API revision — decoded to advance the cursor, not inspected.
    #[ddi(id = 1)]
    pub(super) rev: Option<ApiRev>,
    /// Opcode.
    #[ddi(id = 2)]
    pub(super) op: u32,
    /// Session id, if any.
    #[ddi(id = 3)]
    pub(super) sess_id: Option<u16>,
}

/// The response header, mirroring the core's `DdiRespHdr` on the wire.
///
/// Redeclared here for the same reason as [`ReqHdr`]: the response path
/// stays entirely below the PAL, so nothing about a test command reaches
/// the core's DDI types.
#[derive(Debug, Ddi)]
#[ddi(map)]
pub(super) struct RespHdr {
    /// API revision.
    #[ddi(id = 1)]
    pub(super) rev: Option<ApiRev>,
    /// Opcode, carried as a raw `u32` (`DdiOp` is `repr(u32)`).
    #[ddi(id = 2)]
    pub(super) op: u32,
    /// Session id, if any.
    #[ddi(id = 3)]
    pub(super) sess_id: Option<u16>,
    /// Status, carried as a raw `u32` (`DdiStatus` is a `u32`).
    #[ddi(id = 4)]
    pub(super) status: u32,
    /// Whether the operation was FIPS approved.
    #[ddi(id = 5)]
    pub(super) fips_approved: bool,
}

/// Build a success response header echoing the request revision and opcode.
pub(super) fn success_hdr(hdr: &ReqHdr, sess_id: Option<u16>) -> RespHdr {
    RespHdr {
        rev: hdr.rev,
        op: hdr.op,
        sess_id,
        status: DDI_STATUS_SUCCESS,
        fips_approved: false,
    }
}

/// Encode a response as the map `{0: hdr, 1: data}`, mirroring the core's
/// `encode_resp`, and return the encoded length.
pub(super) fn encode_resp<H, D>(hdr: &H, data: &D, smem: &mut [u8]) -> HsmResult<usize>
where
    H: MborEncode,
    D: MborEncode,
{
    let mut encoder = encode_resp_hdr(hdr, smem)?;
    data.mbor_encode(&mut encoder)?;
    Ok(encoder.position())
}

/// Encode the envelope and header, leaving the encoder at the response data.
pub(super) fn encode_resp_hdr<'a, H: MborEncode>(
    hdr: &H,
    smem: &'a mut [u8],
) -> HsmResult<MborEncoder<'a>> {
    let mut encoder = MborEncoder::new(smem);
    MborMap(2).mbor_encode(&mut encoder)?;
    0u8.mbor_encode(&mut encoder)?;
    hdr.mbor_encode(&mut encoder)?;
    1u8.mbor_encode(&mut encoder)?;
    Ok(encoder)
}
