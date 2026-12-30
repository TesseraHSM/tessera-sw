// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Execution and key-readback helpers for the `RawKeyImport` validation command.

use tsra_ddi_mbor_codec::*;
use tsra_ddi_mbor_types::*;
use zeroize::Zeroize;

use crate::common::*;

/// Import raw key material into validation firmware.
pub fn helper_raw_key_import(
    dev: &mut <tsra_ddi::TsraDdi as tsra_ddi::Ddi>::Dev,
    session_id: Option<u16>,
    rev: Option<DdiApiRev>,
    raw_key: &[u8],
    key_kind: DdiKeyType,
    key_properties: DdiKeyProperties,
) -> tsra_ddi::DdiResult<DdiRawKeyImportCmdResp> {
    use tsra_ddi::DdiDev;
    use tsra_ddi::DdiError;

    let key_properties = key_properties
        .try_into()
        .map_err(|_| DdiError::InvalidParameter)?;
    let mut action_req = DdiRawKeyImportReq {
        raw: MborByteArray::from_slice(raw_key).map_err(|_| DdiError::InvalidParameter)?,
        key_kind,
        key_tag: None,
        key_properties,
    };
    let data = DdiTestActionReq::encode(DdiTestAction::RawKeyImport, &action_req);
    action_req.raw.data_mut().zeroize();
    let data = data.map_err(|_| DdiError::InvalidParameter)?;

    let mut req = DdiRawKeyImportCmdReq {
        hdr: test_action_header(session_id, rev),
        data,
        ext: None,
    };
    let result = dev.exec_op_mbor(&req, &mut None);
    req.data.payload.data_mut().zeroize();
    result
}

/// Read back a fixed-length raw secret and validate its length.
pub fn retrieve_shared_raw_key<const N: usize>(
    dev: &mut <tsra_ddi::TsraDdi as tsra_ddi::Ddi>::Dev,
    session_id: u16,
    rev: Option<DdiApiRev>,
    secret_key_id: u16,
) -> tsra_ddi::DdiResult<[u8; N]> {
    use tsra_ddi::DdiError;

    let resp = crate::helper_get_priv_key(dev, Some(session_id), rev, secret_key_id)?;
    let key_data = resp.data.key_data.as_slice();
    if key_data.len() != N {
        return Err(DdiError::InvalidParameter);
    }

    let mut result = [0u8; N];
    result.copy_from_slice(key_data);
    Ok(result)
}

/// Read back a variable-length raw secret and validate its length.
pub fn retrieve_shared_raw_key_var(
    dev: &mut <tsra_ddi::TsraDdi as tsra_ddi::Ddi>::Dev,
    session_id: u16,
    rev: Option<DdiApiRev>,
    secret_key_id: u16,
    expected_len: usize,
) -> tsra_ddi::DdiResult<std::vec::Vec<u8>> {
    use tsra_ddi::DdiError;

    let resp = crate::helper_get_priv_key(dev, Some(session_id), rev, secret_key_id)?;
    let key_data = resp.data.key_data.as_slice();
    if key_data.len() != expected_len {
        return Err(DdiError::InvalidParameter);
    }
    Ok(key_data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_request_fits_test_action_payload() {
        let req = DdiRawKeyImportReq {
            raw: MborByteArray::from_slice(&[0xa5; 3072])
                .expect("maximum raw key must fit its wire field"),
            key_kind: DdiKeyType::VarHmac512,
            key_tag: Some(u16::MAX),
            key_properties: DdiKeyProperties {
                key_usage: DdiKeyUsage::SignVerify,
                key_availability: DdiKeyAvailability::App,
                key_label: MborByteArray::from_slice(&[0x5a; DDI_MAX_KEY_LABEL_LENGTH])
                    .expect("maximum key label must fit its wire field"),
            }
            .try_into()
            .expect("valid key properties must convert"),
        };

        let payload = DdiTestActionReq::encode(DdiTestAction::RawKeyImport, &req)
            .expect("maximum request must fit the TestAction payload");
        assert!(
            payload.payload.len() <= TEST_ACTION_PAYLOAD_MAX,
            "encoded payload exceeds TestAction capacity"
        );
    }
}
