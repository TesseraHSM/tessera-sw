// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hashing on the device: MBOR `ShaDigest` on legacy sessions, TBOR `Hash`
//! on extended (TBOR) sessions. Both take one whole message per command.

use resiliency_macro::*;
use tsra_ddi_tbor_types::HASH_ALGO_SHA1;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::HASH_ALGO_SHA384;
use tsra_ddi_tbor_types::HASH_ALGO_SHA512;
use tsra_ddi_tbor_types::HASH_ALGO_SHAKE128;
use tsra_ddi_tbor_types::HASH_ALGO_SHAKE256;
use tsra_ddi_tbor_types::HASH_DIGEST_MAX_LEN;
use tsra_ddi_tbor_types::HASH_MSG_MAX_LEN;
use tsra_ddi_tbor_types::TborHashReq;

use super::*;

// Pin the public limits to the wire schemas so they cannot drift.
const _: () = assert!(crate::HSM_DEVICE_HASH_EX_MAX_MSG_LEN == HASH_MSG_MAX_LEN);
const _: () = assert!(crate::HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN == HASH_DIGEST_MAX_LEN);
const _: fn(DdiShaDigestReq) -> MborByteArray<{ crate::HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN }> =
    |req| req.msg;

/// A hash function of the TBOR `Hash` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TborHashFn {
    /// SHA-1 or SHA-2.
    Sha(HsmHashAlgo),
    /// SHAKE128 with the given output length.
    Shake128(u16),
    /// SHAKE256 with the given output length.
    Shake256(u16),
}

impl TborHashFn {
    /// The TBOR `HashAlgo` selector and `out_len`.
    fn wire(self) -> (u8, Option<u16>) {
        match self {
            Self::Sha(HsmHashAlgo::Sha1) => (HASH_ALGO_SHA1, None),
            Self::Sha(HsmHashAlgo::Sha256) => (HASH_ALGO_SHA256, None),
            Self::Sha(HsmHashAlgo::Sha384) => (HASH_ALGO_SHA384, None),
            Self::Sha(HsmHashAlgo::Sha512) => (HASH_ALGO_SHA512, None),
            Self::Shake128(len) => (HASH_ALGO_SHAKE128, Some(len)),
            Self::Shake256(len) => (HASH_ALGO_SHAKE256, Some(len)),
        }
    }
}

/// MBOR `ShaDigest` of `msg` (at most
/// [`HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN`](crate::HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN)
/// bytes) on a legacy session.
#[resiliency_key_gen(session = "session")]
pub(crate) fn sha_digest_mbor(
    session: &HsmSession,
    algo: HsmHashAlgo,
    msg: &[u8],
) -> HsmResult<Vec<u8>> {
    let sha_mode = match algo {
        HsmHashAlgo::Sha1 => DdiHashAlgorithm::Sha1,
        HsmHashAlgo::Sha256 => DdiHashAlgorithm::Sha256,
        HsmHashAlgo::Sha384 => DdiHashAlgorithm::Sha384,
        HsmHashAlgo::Sha512 => DdiHashAlgorithm::Sha512,
    };
    let req = DdiShaDigestCmdReq {
        hdr: build_ddi_req_hdr_sess(DdiOp::ShaDigest, session),
        data: DdiShaDigestReq {
            sha_mode,
            msg: MborByteArray::from_slice(msg).map_hsm_err(HsmError::InvalidArgument)?,
        },
        ext: None,
    };
    let resp = session.with_dev(|dev| dev.exec_op_mbor(&req, &mut None).map_err(HsmError::from))?;
    Ok(resp.data.digest.as_slice().to_vec())
}

/// TBOR `Hash` of `msg` (at most
/// [`HSM_DEVICE_HASH_EX_MAX_MSG_LEN`](crate::HSM_DEVICE_HASH_EX_MAX_MSG_LEN)
/// bytes) on an extended session. The digest is in natural (big-endian)
/// byte order on every API revision.
#[resiliency_key_gen(session = "session")]
pub(crate) fn hash_tbor(session: &HsmSession, hash: TborHashFn, msg: &[u8]) -> HsmResult<Vec<u8>> {
    let (algo, out_len) = hash.wire();
    let req = TborHashReq {
        session_id: session.ex_session_id()?,
        algo,
        out_len,
        msg: msg.to_vec(),
    };
    let mut cookie = None;
    let rev = session.api_rev();
    let resp = session.with_dev(|dev| {
        dev.exec_op_tbor(rev, &req, None, &mut cookie)
            .map_err(HsmError::from)
    })?;
    Ok(resp.digest)
}
