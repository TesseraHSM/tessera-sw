// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AES-256-XTS self-test (CAST) on the BCP, the engine that serves host bulk
//! IOs in the default build.
//!
//! The shared test ([`tsra_fw_core_self_test::run_aes_xts`]) runs one engine
//! command per direction and checks encrypt and decrypt against the vector. The
//! BCP's AES-256-GCM self-test runs through the PAL's GCM
//! ([`tsra_fw_core_self_test::run_aes_gcm`]).

use tsra_fw_hsm_pal_traits::HsmAesOp;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_uno_drivers_bcp::BCP_TWEAK_LEN;
use tsra_fw_uno_drivers_bcp::BcpData;
use tsra_fw_uno_drivers_bcp::BcpError;
use tsra_fw_uno_drivers_bcp::BcpOp;
use tsra_fw_uno_drivers_bcp::XtsRequest;

use crate::UnoHsmIo;
use crate::UnoHsmPal;

/// Runs the AES-256-XTS known-answer test on the BCP.
///
/// `negative` corrupts the encrypt output so the test fails.
pub(super) async fn run_aes_xts(pal: &UnoHsmPal, io: &UnoHsmIo, negative: bool) -> HsmResult<()> {
    tsra_fw_core_self_test::run_aes_xts(
        pal,
        io,
        negative,
        async |op, key1, key2, tweak, src, dst| {
            let tweak: &[u8; BCP_TWEAK_LEN] =
                tweak.try_into().map_err(|_| HsmError::InternalError)?;
            let op = match op {
                HsmAesOp::Encrypt => BcpOp::Encrypt,
                HsmAesOp::Decrypt => BcpOp::Decrypt,
            };
            xts(pal, op, key1, key2, tweak, src, dst).await
        },
    )
    .await
}

/// One whole-transfer XTS command on the BCP, `src` to `dst`.
async fn xts(
    pal: &UnoHsmPal,
    op: BcpOp,
    key1: &[u8],
    key2: &[u8],
    tweak: &[u8; BCP_TWEAK_LEN],
    src: &HsmDmaBuf,
    dst: &mut HsmDmaBuf,
) -> HsmResult<()> {
    let done = pal
        .bcp
        .xts(XtsRequest {
            op,
            key1,
            key2,
            tweak,
            dul: 0,
            data: BcpData::Copy { src, dst },
        })
        .await?;
    if !done.ok() {
        return Err(BcpError::CMD_ERROR);
    }
    Ok(())
}
