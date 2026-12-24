// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-DSA (FIPS 204) commands through the DDI: TBOR sessions only, with
//! caller-held masked private keys. The device keeps no ML-DSA keys.

use resiliency_macro::*;
use tsra_ddi_tbor_types::TborMlDsaGenerateKeyReq;
use tsra_ddi_tbor_types::TborMlDsaSignReq;
use tsra_ddi_tbor_types::TborMlDsaVerifyReq;
use tsra_ddi_tbor_types::TborStatus;

use super::*;

/// Maps a post-quantum command failure. `UnsupportedCmd` means the device
/// cannot perform the request: it has no PQC engine (`bulk_crypto`
/// firmware), or lacks an optional variant such as deterministic signing.
pub(crate) fn pqc_error(err: DdiError) -> HsmError {
    match err {
        DdiError::TborStatus(TborStatus::UnsupportedCmd) => HsmError::UnsupportedAlgorithm,
        other => HsmError::from(other),
    }
}

/// TBOR `MlDsaGenerateKey`: a key pair of `key_kind` (a seed kind), the
/// private key masked under `scope`. Returns `(masked_key, public_key)`.
#[resiliency_key_gen(session = "session")]
pub(crate) fn mldsa_generate_key(
    session: &HsmSession,
    key_kind: u8,
    scope: u8,
) -> HsmResult<(Vec<u8>, Vec<u8>)> {
    let req = TborMlDsaGenerateKeyReq {
        session_id: session.ex_session_id()?,
        scope,
        key_kind,
    };
    let mut cookie = None;
    let rev = session.api_rev();
    let resp = session.with_dev(|dev| {
        dev.exec_op_tbor(rev, &req, None, &mut cookie)
            .map_err(pqc_error)
    })?;
    Ok((resp.masked_key, resp.pub_key))
}

/// TBOR `MlDsaSign`: signs the message representative `mu` with a masked
/// private key, randomized as `hedge` (a TBOR `MlDsaHedge`) selects.
#[resiliency_key_gen(session = "session")]
pub(crate) fn mldsa_sign(
    session: &HsmSession,
    masked_key: &[u8],
    mu: &[u8],
    hedge: u8,
) -> HsmResult<Vec<u8>> {
    let req = TborMlDsaSignReq {
        session_id: session.ex_session_id()?,
        masked_key: masked_key.to_vec(),
        mu: mu.to_vec(),
        hedge,
    };
    let mut cookie = None;
    let rev = session.api_rev();
    let resp = session.with_dev(|dev| {
        dev.exec_op_tbor(rev, &req, None, &mut cookie)
            .map_err(pqc_error)
    })?;
    Ok(resp.signature)
}

/// TBOR `MlDsaVerify`: whether `signature` is valid for `mu` under
/// `pub_key`. An invalid signature is `Ok(false)`.
#[resiliency_key_gen(session = "session")]
pub(crate) fn mldsa_verify(
    session: &HsmSession,
    pub_key: &[u8],
    mu: &[u8],
    signature: &[u8],
) -> HsmResult<bool> {
    let req = TborMlDsaVerifyReq {
        session_id: session.ex_session_id()?,
        pub_key: pub_key.to_vec(),
        mu: mu.to_vec(),
        signature: signature.to_vec(),
    };
    let mut cookie = None;
    let rev = session.api_rev();
    session.with_dev(|dev| match dev.exec_op_tbor(rev, &req, None, &mut cookie) {
        Ok(_) => Ok(true),
        Err(DdiError::TborStatus(TborStatus::MlDsaVerifyFailed)) => Ok(false),
        Err(err) => Err(pqc_error(err)),
    })
}
