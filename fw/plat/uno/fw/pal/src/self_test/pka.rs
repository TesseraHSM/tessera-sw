// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Per-engine PKA cryptographic algorithm self-tests (CAST).
//!
//! Unlike the algorithm-level KATs (AES / HKDF / KBKDF), the PKA tests validate
//! **each hardware PKA engine individually**: they pin a specific engine via
//! [`UpkaDriver::acquire_engine`] and run the operation on that engine, so the
//! caller can cover all [`PKA_ENGINES`] engines.
//!
//! The shared tests in [`tsra_fw_core_self_test`] own the vectors' checks;
//! this module stages each vector in the PKA operand layout (little-endian)
//! in the self-test IO slot's DMA buffer and runs the primitive on the
//! pinned engine.

use tsra_fw_core_self_test::ids::PKA_ID_ENGINES;
use tsra_fw_core_self_test::vectors::ECDH_384_KAT;
use tsra_fw_core_self_test::vectors::ECDH_P384_PRIME_LE;
use tsra_fw_core_self_test::vectors::ECDSA_384_SIGN_KAT;
use tsra_fw_core_self_test::vectors::RSA_2K_CRT_KAT;
use tsra_fw_core_self_test::vectors::RSA_2K_MOD_EXP_KAT;
use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmScopedAlloc;
use tsra_fw_uno_drivers_upka::UpkaEccCurve;
use tsra_fw_uno_drivers_upka::UpkaRsaKeyType;
use tsra_fw_uno_reg_soc::io_gsram::UPKA_ENGINE_CMD_COUNT;

use crate::UnoHsmIo;
use crate::UnoHsmPal;

/// Number of hardware PKA engines to validate (one self-test run each).
pub(super) const PKA_ENGINES: u8 = UPKA_ENGINE_CMD_COUNT as u8;

// Every engine needs its own negative self-test IDs.
const _: () = assert!(PKA_ENGINES == PKA_ID_ENGINES);

/// RSA-2048 modulus size in bytes.
const RSA_2K_LEN: usize = 256;

/// NIST P-384 field element size in bytes.
const P384_FIELD_LEN: usize = 48;

/// Runs `c^d mod n` on PKA engine `engine` with the private key `key`.
async fn mod_exp_on_engine(
    pal: &UnoHsmPal,
    engine: u8,
    key_type: UpkaRsaKeyType,
    key: &HsmDmaBuf,
    input: &HsmDmaBuf,
    output: &mut HsmDmaBuf,
) -> HsmResult<()> {
    let mut eng = pal.pka.acquire_engine(engine).await?;
    let outcome = eng.rsa_mod_exp_priv(key_type, key, input, output).await;
    let release = eng.release().await;
    outcome?;
    release?;
    Ok(())
}

/// Runs the RSA-2048 mod-exp (private-key) known-answer test on PKA engine
/// `engine`, followed by the OAEP-decode (SHA-256) KEK check.
///
/// Stages the private key as `d ‖ n` (exponent then modulus). See
/// [`tsra_fw_core_self_test::run_rsa_mod_exp`].
pub(super) async fn run_rsa_mod_exp_on_engine(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    engine: u8,
    negative: bool,
) -> HsmResult<()> {
    let v = &RSA_2K_MOD_EXP_KAT;
    tsra_fw_core_self_test::run_rsa_mod_exp(pal, io, negative, async |output| {
        pal.alloc_scoped_async(io, async |scope| {
            let key = scope.dma_alloc(RSA_2K_LEN * 2)?;
            key[..RSA_2K_LEN].copy_from_slice(v.d);
            key[RSA_2K_LEN..].copy_from_slice(v.n);
            let input = scope.dma_alloc(RSA_2K_LEN)?;
            input.copy_from_slice(v.c);
            mod_exp_on_engine(pal, engine, UpkaRsaKeyType::Rsa2048, key, input, output).await
        })
        .await
    })
    .await
}

/// Runs the RSA-2048 CRT mod-exp (private-key) known-answer test on PKA engine
/// `engine`.
///
/// Stages the CRT private key in the PKA operand layout
/// `param1 ‖ param2 ‖ e`: `param1` (`p ‖ q ‖ dp ‖ dq`, 2·k) then `param2`
/// (`n ‖ n1q ‖ n2p`, 3·k), plus the 4-byte public exponent the driver
/// requires after them (unused by the private exponentiation, so left zero).
/// See [`tsra_fw_core_self_test::run_rsa_mod_exp_crt`].
pub(super) async fn run_rsa_mod_exp_crt_on_engine(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    engine: u8,
    negative: bool,
) -> HsmResult<()> {
    const RSA_CRT_PUB_EXP_LEN: usize = 4;
    let v = &RSA_2K_CRT_KAT;
    tsra_fw_core_self_test::run_rsa_mod_exp_crt(pal, io, negative, async |output| {
        pal.alloc_scoped_async(io, async |scope| {
            let p1 = v.param1.len();
            let key = scope.dma_alloc_zeroed(p1 + v.param2.len() + RSA_CRT_PUB_EXP_LEN)?;
            key[..p1].copy_from_slice(v.param1);
            key[p1..p1 + v.param2.len()].copy_from_slice(v.param2);
            let input = scope.dma_alloc(RSA_2K_LEN)?;
            input.copy_from_slice(v.c);
            mod_exp_on_engine(pal, engine, UpkaRsaKeyType::Rsa2048Crt, key, input, output).await
        })
        .await
    })
    .await
}

/// Runs the ECDH P-384 (ECC CDH primitive) known-answer test on PKA engine
/// `engine`.
///
/// Derives `z = d_iut * Q_cavs` with one point multiplication on the pinned
/// engine (the driver sets up the Montgomery constant from the curve prime
/// and validates the peer point on the curve). The peer key, scalar and
/// prime are little-endian, the PKA operand order. See
/// [`tsra_fw_core_self_test::run_ecdh`].
pub(super) async fn run_ecdh_on_engine(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    engine: u8,
    negative: bool,
) -> HsmResult<()> {
    let v = &ECDH_384_KAT;
    tsra_fw_core_self_test::run_ecdh(pal, io, negative, async |out| {
        pal.alloc_scoped_async(io, async |scope| {
            let pub_key = scope.dma_alloc(P384_FIELD_LEN * 2)?;
            pub_key[..P384_FIELD_LEN].copy_from_slice(v.qcavs_x);
            pub_key[P384_FIELD_LEN..].copy_from_slice(v.qcavs_y);
            let priv_key = scope.dma_alloc(P384_FIELD_LEN)?;
            priv_key.copy_from_slice(v.d_iut);
            let prime = scope.dma_alloc(P384_FIELD_LEN)?;
            prime.copy_from_slice(ECDH_P384_PRIME_LE);
            let mont_result = scope.dma_alloc(P384_FIELD_LEN)?;
            // Point multiplication writes both coordinates; the secret is X.
            let point = scope.dma_alloc_zeroed(P384_FIELD_LEN * 2)?;
            let point_valid = scope.dma_alloc(4)?;

            let mut eng = pal.pka.acquire_engine(engine).await?;
            let outcome = eng
                .ecdh_derive(
                    UpkaEccCurve::P384,
                    &*priv_key,
                    &*pub_key,
                    &mut *point,
                    &*prime,
                    &mut *mont_result,
                    &mut *point_valid,
                )
                .await;
            let release = eng.release().await;
            outcome?;
            release?;
            out.copy_from_slice(&point[..P384_FIELD_LEN]);
            Ok::<(), HsmError>(())
        })
        .await
    })
    .await
}

/// Runs the ECDSA P-384 fixed-nonce sign known-answer test on PKA engine
/// `engine`.
///
/// Signs with the shared driver primitive
/// [`UnoHsmPal::ecc_sign_with_k_on_engine`], pinned to `engine`, so the
/// self-test and the production PID-cert signer run the same Montgomery
/// sequence. All operands are little-endian. See
/// [`tsra_fw_core_self_test::run_ecdsa`].
pub(super) async fn run_ecdsa_on_engine(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    engine: u8,
    negative: bool,
) -> HsmResult<()> {
    let v = &ECDSA_384_SIGN_KAT;
    tsra_fw_core_self_test::run_ecdsa(pal, io, negative, async |r, s| {
        pal.alloc_scoped_async(io, async |scope| {
            let k = scope.dma_alloc(P384_FIELD_LEN)?;
            k.copy_from_slice(v.k);
            let digest = scope.dma_alloc(P384_FIELD_LEN)?;
            digest.copy_from_slice(v.digest);
            let priv_key = scope.dma_alloc(P384_FIELD_LEN)?;
            priv_key.copy_from_slice(v.private_key);
            pal.ecc_sign_with_k_on_engine(io, UpkaEccCurve::P384, engine, k, digest, priv_key, r, s)
                .await
        })
        .await
    })
    .await
}
