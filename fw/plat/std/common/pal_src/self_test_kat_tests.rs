// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Runs the shared `tsra_fw_core_self_test` KATs through the std PAL.

#![allow(clippy::unwrap_used)]

use tsra_fw_core_self_test as kat;
use tsra_fw_core_self_test::vectors::ECDH_384_KAT;
use tsra_fw_core_self_test::vectors::ECDSA_384_SIGN_KAT;
use tsra_fw_core_self_test::vectors::RSA_2K_CRT_KAT;
use tsra_fw_core_self_test::vectors::RSA_2K_MOD_EXP_KAT;

use super::*;
use crate::self_test as st;

fn pal_and_io() -> (StdHsmPal, StdHsmIo) {
    let (_tx, rx) = async_channel::bounded(1);
    let pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
    let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
    let io = StdHsmIo::admin(HsmPartId::from(0u8), 0, reply_tx);
    (pal, io)
}

/// Runs the shared PKA KAT logic with closures that write the vectors'
/// expected outputs, little-endian. `negative` corrupts each result.
async fn run_pka(pal: &StdHsmPal, io: &StdHsmIo, negative: bool) -> [HsmResult<()>; 4] {
    let rsa = kat::run_rsa_mod_exp(pal, io, negative, async |out| {
        out.copy_from_slice(RSA_2K_MOD_EXP_KAT.k);
        Ok(())
    })
    .await;
    let crt = kat::run_rsa_mod_exp_crt(pal, io, negative, async |out| {
        out.copy_from_slice(RSA_2K_CRT_KAT.k);
        Ok(())
    })
    .await;
    let ecdh = kat::run_ecdh(pal, io, negative, async |out| {
        for (dst, &src) in out.iter_mut().zip(ECDH_384_KAT.z_iut.iter().rev()) {
            *dst = src;
        }
        Ok(())
    })
    .await;
    let ecdsa = kat::run_ecdsa(pal, io, negative, async |r, s| {
        r.copy_from_slice(ECDSA_384_SIGN_KAT.r);
        s.copy_from_slice(ECDSA_384_SIGN_KAT.s);
        Ok(())
    })
    .await;
    [rsa, crt, ecdh, ecdsa]
}

#[tokio::test]
async fn shared_kats_pass() {
    let (pal, io) = pal_and_io();
    kat::run_aes_cbc(&pal, &io, false).await.unwrap();
    kat::run_aes_ecb(&pal, &io, false).await.unwrap();
    kat::run_aes_kwp(&pal, &io, false).await.unwrap();
    kat::run_aes_gcm(&pal, &io, false).await.unwrap();
    kat::run_hkdf(&pal, &io, false).await.unwrap();
    kat::run_kbkdf(&pal, &io, false).await.unwrap();
    st::run_aes_xts(&pal, &io, false).await.unwrap();
    assert_eq!(run_pka(&pal, &io, false).await, [Ok(()); 4]);
}

#[tokio::test]
async fn shared_kats_detect_corrupted_result() {
    let (pal, io) = pal_and_io();
    let mismatch = Err(HsmError::SelfTestKatMismatch);
    assert_eq!(kat::run_aes_cbc(&pal, &io, true).await, mismatch);
    assert_eq!(kat::run_aes_ecb(&pal, &io, true).await, mismatch);
    assert_eq!(kat::run_aes_kwp(&pal, &io, true).await, mismatch);
    assert_eq!(kat::run_aes_gcm(&pal, &io, true).await, mismatch);
    assert_eq!(kat::run_hkdf(&pal, &io, true).await, mismatch);
    assert_eq!(kat::run_kbkdf(&pal, &io, true).await, mismatch);
    assert_eq!(st::run_aes_xts(&pal, &io, true).await, mismatch);
    assert_eq!(st::run_rsa_mod_exp(&pal, &io, true).await, mismatch);
    assert_eq!(st::run_rsa_mod_exp_crt(&pal, &io, true).await, mismatch);
    assert_eq!(st::run_ecdh(&pal, &io, true).await, mismatch);
    assert_eq!(run_pka(&pal, &io, true).await, [mismatch; 4]);
}
