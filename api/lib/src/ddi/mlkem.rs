// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-KEM (FIPS 203) commands through the DDI: TBOR sessions only, with
//! caller-held masked decapsulation keys. Shared secrets return masked under
//! the requested scope.

use resiliency_macro::*;
use tsra_ddi_tbor_types::TborMlKemDecapsulateReq;
use tsra_ddi_tbor_types::TborMlKemEncapsulateReq;
use tsra_ddi_tbor_types::TborMlKemGenerateKeyReq;

use super::*;

/// TBOR `MlKemGenerateKey`: a key pair of `key_kind` (a seed kind), the
/// decapsulation key masked under `scope`. Returns `(masked_key,
/// public_key)`.
#[resiliency_key_gen(session = "session")]
pub(crate) fn mlkem_generate_key(
    session: &HsmSession,
    key_kind: u8,
    scope: u8,
) -> HsmResult<(Vec<u8>, Vec<u8>)> {
    let req = TborMlKemGenerateKeyReq {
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

/// TBOR `MlKemEncapsulate` to `pub_key`. Returns `(ciphertext,
/// masked_secret)`, the secret masked under `scope`.
#[resiliency_key_gen(session = "session")]
pub(crate) fn mlkem_encapsulate(
    session: &HsmSession,
    pub_key: &[u8],
    scope: u8,
) -> HsmResult<(Vec<u8>, Vec<u8>)> {
    let req = TborMlKemEncapsulateReq {
        session_id: session.ex_session_id()?,
        scope,
        pub_key: pub_key.to_vec(),
    };
    let mut cookie = None;
    let rev = session.api_rev();
    let resp = session.with_dev(|dev| {
        dev.exec_op_tbor(rev, &req, None, &mut cookie)
            .map_err(pqc_error)
    })?;
    Ok((resp.ciphertext, resp.masked_shared_secret))
}

/// TBOR `MlKemDecapsulate` of `ciphertext` with a masked decapsulation key.
/// Returns the shared secret masked under `scope`.
#[resiliency_key_gen(session = "session")]
pub(crate) fn mlkem_decapsulate(
    session: &HsmSession,
    masked_key: &[u8],
    ciphertext: &[u8],
    scope: u8,
) -> HsmResult<Vec<u8>> {
    let req = TborMlKemDecapsulateReq {
        session_id: session.ex_session_id()?,
        scope,
        masked_key: masked_key.to_vec(),
        ciphertext: ciphertext.to_vec(),
    };
    let mut cookie = None;
    let rev = session.api_rev();
    let resp = session.with_dev(|dev| {
        dev.exec_op_tbor(rev, &req, None, &mut cookie)
            .map_err(pqc_error)
    })?;
    Ok(resp.masked_shared_secret)
}
