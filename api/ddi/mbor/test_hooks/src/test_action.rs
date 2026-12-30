// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Semantic request API and execution helper for general TestAction commands.
//!
//! Wire structures are kept in `common`; this module maps each typed request
//! to its action selector and opaque action-specific payload.

use tsra_ddi_mbor_codec::MborEncode;
use tsra_ddi_mbor_codec::MborEncodeError;
use tsra_ddi_mbor_types::DdiApiRev;
use tsra_ddi_mbor_types::MborError;

use crate::common::*;

/// Typed TestAction request that keeps each action paired with its payload.
#[derive(Debug)]
pub enum TestActionRequest {
    Level1SkipIo,
    SetLevel2SkipIo,
    ClearLevel2SkipIo,
    InvalidateCertSizeCache,
    TriggerIoFailure,
    TriggerDmaOutFailure,
    TriggerDmaEndFailure,
    TriggerCrash(DdiTestActionCrashReqInfo),
    ExecuteNegativeSelfTest(u32),
    PinPolicyOverride(DdiTestActionPinPolicyConfig),
    PinPolicyClear,
    ForcePkaInstance(Option<u8>),
    TriggerRngHwFailure,
    ToggleFipsApprovedState,
    TriggerNegativePctFailure(DdiTestActionNegativePctFailureReqInfo),
    TriggerEccError(DdiTestActionEccErrorInfo),
    TriggerTdispInterrupt(DdiTestActionInterruptSimulationType),
    ClearUserCredentials,
    ClearProvisioningState,
    UpdateSvn(u64),
    TriggerGdmaError(DdiTestActionGDMAErrorType),
    ClearBk3,
    TriggerStackValidation(DdiTestActionStackValidationReqInfo),
    TriggerUcdError(DdiTestActionUCDErrorType),
    TestCapabilities,
}

/// Restricts semantic TestAction conversion to the defined payload maps.
trait TestActionPayload: MborEncode {}

impl TestActionPayload for DdiTestActionCrashReqInfo {}
impl TestActionPayload for DdiTestActionNegativeSelfTestReqInfo {}
impl TestActionPayload for DdiTestActionPinPolicyConfig {}
impl TestActionPayload for DdiTestActionForcePkaInstanceReqInfo {}
impl TestActionPayload for DdiTestActionNegativePctFailureReqInfo {}
impl TestActionPayload for DdiTestActionEccErrorInfo {}
impl TestActionPayload for DdiTestActionInterruptReqInfo {}
impl TestActionPayload for DdiTestActionUpdateSvnReqInfo {}
impl TestActionPayload for DdiTestActionGdmaErrorReqInfo {}
impl TestActionPayload for DdiTestActionStackValidationReqInfo {}
impl TestActionPayload for DdiTestActionUcdErrorReqInfo {}

fn encode_test_action_payload<T: TestActionPayload>(
    request_info: &T,
) -> Result<DdiTestActionPayload, MborEncodeError> {
    encode_action_payload(request_info)
}

impl TryFrom<TestActionRequest> for DdiTestActionReq {
    type Error = MborEncodeError;

    fn try_from(request: TestActionRequest) -> Result<Self, Self::Error> {
        let (action, payload) = match request {
            TestActionRequest::Level1SkipIo => (DdiTestAction::Level1SkipIo, None),
            TestActionRequest::SetLevel2SkipIo => (DdiTestAction::SetLevel2SkipIo, None),
            TestActionRequest::ClearLevel2SkipIo => (DdiTestAction::ClearLevel2SkipIo, None),
            TestActionRequest::InvalidateCertSizeCache => {
                (DdiTestAction::InvalidateCertSizeCache, None)
            }
            TestActionRequest::TriggerIoFailure => (DdiTestAction::TriggerIoFailure, None),
            TestActionRequest::TriggerDmaOutFailure => (DdiTestAction::TriggerDmaOutFailure, None),
            TestActionRequest::TriggerDmaEndFailure => (DdiTestAction::TriggerDmaEndFailure, None),
            TestActionRequest::TriggerCrash(value) => (
                DdiTestAction::TriggerCrash,
                Some(encode_test_action_payload(&value)?),
            ),
            TestActionRequest::ExecuteNegativeSelfTest(value) => (
                DdiTestAction::ExecuteNegativeSelfTest,
                Some(encode_test_action_payload(
                    &DdiTestActionNegativeSelfTestReqInfo { neg_test_id: value },
                )?),
            ),
            TestActionRequest::PinPolicyOverride(value) => (
                DdiTestAction::PinPolicyOverride,
                Some(encode_test_action_payload(&value)?),
            ),
            TestActionRequest::PinPolicyClear => (DdiTestAction::PinPolicyClear, None),
            TestActionRequest::ForcePkaInstance(value) => {
                let payload = value
                    .map(|force_pka_instance| {
                        encode_test_action_payload(&DdiTestActionForcePkaInstanceReqInfo {
                            force_pka_instance,
                        })
                    })
                    .transpose()?;
                (DdiTestAction::ForcePkaInstance, payload)
            }
            TestActionRequest::TriggerRngHwFailure => (DdiTestAction::TriggerRngHwFailure, None),
            TestActionRequest::ToggleFipsApprovedState => {
                (DdiTestAction::ToggleFipsApprovedState, None)
            }
            TestActionRequest::TriggerNegativePctFailure(value) => (
                DdiTestAction::TriggerNegativePctFailure,
                Some(encode_test_action_payload(&value)?),
            ),
            TestActionRequest::TriggerEccError(value) => (
                DdiTestAction::TriggerEccError,
                Some(encode_test_action_payload(&value)?),
            ),
            TestActionRequest::TriggerTdispInterrupt(value) => (
                DdiTestAction::TriggerTdispInterrupt,
                Some(encode_test_action_payload(
                    &DdiTestActionInterruptReqInfo {
                        interrupt_type: value,
                    },
                )?),
            ),
            TestActionRequest::ClearUserCredentials => (DdiTestAction::ClearUserCredentials, None),
            TestActionRequest::ClearProvisioningState => {
                (DdiTestAction::ClearProvisioningState, None)
            }
            TestActionRequest::UpdateSvn(value) => (
                DdiTestAction::UpdateSvn,
                Some(encode_test_action_payload(
                    &DdiTestActionUpdateSvnReqInfo { updated_svn: value },
                )?),
            ),
            TestActionRequest::TriggerGdmaError(value) => (
                DdiTestAction::TriggerGdmaError,
                Some(encode_test_action_payload(
                    &DdiTestActionGdmaErrorReqInfo {
                        gdma_error_type: value,
                    },
                )?),
            ),
            TestActionRequest::ClearBk3 => (DdiTestAction::ClearBk3, None),
            TestActionRequest::TriggerStackValidation(value) => (
                DdiTestAction::TriggerStackValidation,
                Some(encode_test_action_payload(&value)?),
            ),
            TestActionRequest::TriggerUcdError(value) => (
                DdiTestAction::TriggerUcdError,
                Some(encode_test_action_payload(&DdiTestActionUcdErrorReqInfo {
                    ucd_error_type: value,
                })?),
            ),
            TestActionRequest::TestCapabilities => (DdiTestAction::TestCapabilities, None),
        };

        match payload {
            Some(payload) => Ok(Self::with_payload(action, payload)),
            None => Self::empty(action),
        }
    }
}

/// Execute a typed TestAction request against validation firmware.
pub fn helper_test_action_cmd(
    dev: &<tsra_ddi::TsraDdi as tsra_ddi::Ddi>::Dev,
    session_id: u16,
    rev: Option<DdiApiRev>,
    request: TestActionRequest,
) -> tsra_ddi::DdiResult<DdiTestActionCmdResp> {
    use tsra_ddi::DdiDev;
    use tsra_ddi::DdiError;

    let data = DdiTestActionReq::try_from(request).map_err(|_| DdiError::InvalidParameter)?;
    let req = DdiTestActionCmdReq {
        hdr: test_action_header(Some(session_id), rev),
        data,
        ext: None,
    };
    dev.exec_op_mbor(&req, &mut None)
}

/// Firmware built with Tessera test hooks (`tsra_test_hooks`): `TestAction`
/// crash, ECC, GDMA, credential and negative PCT actions.
pub const TEST_CAP_TSRA_TEST_HOOKS: u32 = 1 << 0;

/// Firmware built with FIPS validation hooks (`fips_validation_hooks`):
/// `GetPrivKey`, `RawKeyImport`, `GetRng` and `TriggerNegativePctFailure`.
pub const TEST_CAP_FIPS_VALIDATION_HOOKS: u32 = 1 << 1;

/// Query the test capabilities of the firmware on `dev`, on the open session
/// `session_id`, with the [`DdiTestAction::TestCapabilities`] action. Returns
/// the `TEST_CAP_*` bitmap that firmware built with either hook feature
/// answers; a production image has no `TestAction` and answers
/// `UnsupportedCmd`.
pub fn helper_test_capabilities(
    dev: &<tsra_ddi::TsraDdi as tsra_ddi::Ddi>::Dev,
    session_id: u16,
    rev: Option<DdiApiRev>,
) -> tsra_ddi::DdiResult<u32> {
    let resp = helper_test_action_cmd(dev, session_id, rev, TestActionRequest::TestCapabilities)?;
    resp.data
        .result
        .ok_or(tsra_ddi::DdiError::MborError(MborError::DecodeError))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use tsra_ddi_mbor_codec::MborDecode;
    use tsra_ddi_mbor_codec::MborDecoder;
    use tsra_ddi_mbor_codec::MborMap;

    use super::*;

    #[test]
    fn parameterized_actions_use_map_payloads() {
        let requests = [
            TestActionRequest::TriggerCrash(DdiTestActionCrashReqInfo {
                crash_type: DdiTestActionCrashType::Panic,
                cpu_id: DdiTestActionSocCpuId::Hsm,
            }),
            TestActionRequest::ExecuteNegativeSelfTest(1),
            TestActionRequest::PinPolicyOverride(DdiTestActionPinPolicyConfig {
                delay_increment: Some(1),
                state: None,
                delay: None,
                allowed_attempts: None,
                lockout_delay: None,
            }),
            TestActionRequest::ForcePkaInstance(Some(1)),
            TestActionRequest::TriggerNegativePctFailure(DdiTestActionNegativePctFailureReqInfo {
                neg_pct_skip_cnt: 1,
                pct_kind: DdiTestActionNegativePctKind::UnwrappingKey,
            }),
            TestActionRequest::TriggerEccError(DdiTestActionEccErrorInfo {
                ecc_error_type: DdiTestActionEccErrorType::DtcmDoubleBit,
                cpu_id: DdiTestActionSocCpuId::Hsm,
            }),
            TestActionRequest::TriggerTdispInterrupt(DdiTestActionInterruptSimulationType::Tdisp),
            TestActionRequest::UpdateSvn(1),
            TestActionRequest::TriggerGdmaError(DdiTestActionGDMAErrorType::GdmaDataAccessErrorBit),
            TestActionRequest::TriggerStackValidation(DdiTestActionStackValidationReqInfo {
                stack_error_type: DdiTestStackErrorType::StackOverflow,
                cpu_id: DdiTestActionSocCpuId::Hsm,
            }),
            TestActionRequest::TriggerUcdError(DdiTestActionUCDErrorType::UcdIbDflOverflowError),
        ];

        for request in requests {
            let wire = DdiTestActionReq::try_from(request).expect("payload must encode");
            let mut decoder = MborDecoder::new(wire.payload.as_slice(), false);
            MborMap::mbor_decode(&mut decoder).expect("payload must start with an MBOR map");
        }
    }

    #[test]
    fn negative_pct_payload_carries_kind_and_skip() {
        let wire = DdiTestActionReq::try_from(TestActionRequest::TriggerNegativePctFailure(
            DdiTestActionNegativePctFailureReqInfo {
                neg_pct_skip_cnt: 2,
                pct_kind: DdiTestActionNegativePctKind::SessionEncKey,
            },
        ));
        assert!(wire.is_ok(), "payload must encode: {wire:?}");
        let wire = wire.unwrap();
        assert_eq!(wire.action, DdiTestAction::TriggerNegativePctFailure);

        let mut decoder = MborDecoder::new(wire.payload.as_slice(), false);
        let info = DdiTestActionNegativePctFailureReqInfo::mbor_decode(&mut decoder);
        assert!(info.is_ok(), "payload must decode: {info:?}");
        let info = info.unwrap();
        assert_eq!(info.pct_kind, DdiTestActionNegativePctKind::SessionEncKey);
        assert_eq!(info.neg_pct_skip_cnt, 2);
        assert_eq!(decoder.position(), wire.payload.as_slice().len());
    }

    #[test]
    fn parameterless_actions_use_empty_payloads() {
        let requests = [
            TestActionRequest::ClearUserCredentials,
            TestActionRequest::ForcePkaInstance(None),
            TestActionRequest::TestCapabilities,
        ];

        for request in requests {
            let wire = DdiTestActionReq::try_from(request).expect("request must encode");
            assert!(wire.payload.is_empty());
        }
    }

    #[test]
    fn negative_test_id_round_trips_through_the_action_payload() {
        for id in [0, 5, 6, 8, 9, 72, 73, 74, 75, 76] {
            let wire = DdiTestActionReq::try_from(TestActionRequest::ExecuteNegativeSelfTest(id))
                .expect("negative self-test must encode");
            assert_eq!(wire.action, DdiTestAction::ExecuteNegativeSelfTest);
            let mut decoder = MborDecoder::new(wire.payload.as_slice(), false);
            let payload = DdiTestActionNegativeSelfTestReqInfo::mbor_decode(&mut decoder)
                .expect("negative self-test payload must decode");
            assert_eq!(payload.neg_test_id, id);
            assert_eq!(decoder.position(), wire.payload.len());
        }
    }
}
