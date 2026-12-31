// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PKA known-answer tests: RSA-2048 mod-exp (with the OAEP KEK check),
//! RSA-2048 CRT mod-exp, ECDH P-384 and ECDSA P-384 sign.
//!
//! The platform supplies the PKA primitive as a closure, so it can stage the
//! vector's key in its own operand layout and pin the operation to one
//! engine. Each closure writes its result little-endian, as the vectors
//! store it. The test corrupts the result when `negative` selects it and
//! checks it against the vector.

use tsra_fw_hsm_core_tracing::error;
use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmDigestForm;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmHash;
use tsra_fw_hsm_pal_traits::HsmHashAlgo;
use tsra_fw_hsm_pal_traits::HsmKdf;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmScopedAlloc;

use crate::corrupt_kat_output;
use crate::vectors::ECDH_384_KAT;
use crate::vectors::ECDSA_384_SIGN_KAT;
use crate::vectors::OAEP_KEK_SELF_TEST;
use crate::vectors::RSA_2K_CRT_KAT;
use crate::vectors::RSA_2K_MOD_EXP_KAT;

/// RSA-2048 modulus size in bytes.
const RSA_2K_LEN: usize = 256;

/// NIST P-384 field element size in bytes.
const P384_FIELD_LEN: usize = 48;

/// SHA-256 digest length, the OAEP hash.
const OAEP_H_LEN: usize = 32;

/// Runs the RSA-2048 mod-exp known-answer test, followed by the OAEP-decode
/// (SHA-256, empty label) KEK check.
///
/// `mod_exp(out)` must write `c^d mod n` for
/// [`RSA_2K_MOD_EXP_KAT`] into the 256-byte `out`, little-endian. The test
/// compares it against the expected plaintext, then OAEP-decodes that block
/// with the PAL's SHA-256 and MGF1 and compares the recovered KEK against
/// [`OAEP_KEK_SELF_TEST`]. `negative` corrupts the mod-exp output. Returns
/// [`HsmError::SelfTestKatMismatch`] on any mismatch, or any error surfaced
/// by `mod_exp`, the PAL or the allocator.
pub async fn run_rsa_mod_exp<P, F>(pal: &P, io: &P::Io, negative: bool, mod_exp: F) -> HsmResult<()>
where
    P: HsmAlloc + HsmHash + HsmKdf,
    F: AsyncFnOnce(&mut HsmDmaBuf) -> HsmResult<()>,
{
    let v = &RSA_2K_MOD_EXP_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let output = scope.dma_alloc_zeroed(RSA_2K_LEN)?;
        mod_exp(&mut *output).await?;
        corrupt_kat_output(output, negative)?;
        // KAT vectors are public, fixed test data: a plain comparison is
        // correct.
        if &output[..] != v.k {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "RSA-2K mod-exp KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        // The little-endian mod-exp output reversed is the OAEP-encoded
        // message `EM = 0x00 ‖ maskedSeed ‖ maskedDB`.
        let em = scope.dma_alloc(RSA_2K_LEN)?;
        for (dst, &src) in em.iter_mut().zip(output.iter().rev()) {
            *dst = src;
        }
        if em[0] != 0x00 {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "RSA-2K OAEP leading byte nonzero"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        // seed = maskedSeed XOR MGF(maskedDB, hLen).
        {
            let (seed, db) = em[1..].split_at_mut(OAEP_H_LEN);
            pal.mgf1_xor(io, HsmHashAlgo::Sha256, db, seed).await?;
        }
        // DB = maskedDB XOR MGF(seed, dbLen).
        {
            let (seed, db) = em[1..].split_at_mut(OAEP_H_LEN);
            pal.mgf1_xor(io, HsmHashAlgo::Sha256, seed, db).await?;
        }

        // lHash' must equal SHA-256 of the empty label.
        let label_hash = scope.dma_alloc(OAEP_H_LEN)?;
        pal.hash(
            io,
            HsmHashAlgo::Sha256,
            &output[..0],
            HsmDigestForm::Standard,
            Some(label_hash),
        )
        .await?;
        let db: &[u8] = &em[1 + OAEP_H_LEN..];
        let label_hash: &[u8] = &label_hash[..];
        if &db[..OAEP_H_LEN] != label_hash {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "RSA-2K OAEP lHash mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        // DB = lHash' ‖ PS(0x00…) ‖ 0x01 ‖ M.
        let ps_and_m = &db[OAEP_H_LEN..];
        let sep = match ps_and_m.iter().position(|&x| x == 0x01) {
            Some(s) if ps_and_m[..s].iter().all(|&x| x == 0x00) => s,
            _ => {
                error!(
                    "selftest",
                    HsmError::SelfTestKatMismatch,
                    "RSA-2K OAEP separator invalid"
                );
                return Err(HsmError::SelfTestKatMismatch);
            }
        };
        if &ps_and_m[sep + 1..] != OAEP_KEK_SELF_TEST {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "RSA-2K OAEP KEK mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}

/// Runs the RSA-2048 CRT mod-exp known-answer test.
///
/// `mod_exp(out)` must write `c^d mod n` for [`RSA_2K_CRT_KAT`] into the
/// 256-byte `out`, little-endian. `negative` corrupts the output. Returns
/// [`HsmError::SelfTestKatMismatch`] on a mismatch, or any error surfaced by
/// `mod_exp` or the allocator.
pub async fn run_rsa_mod_exp_crt<P, F>(
    pal: &P,
    io: &P::Io,
    negative: bool,
    mod_exp: F,
) -> HsmResult<()>
where
    P: HsmAlloc,
    F: AsyncFnOnce(&mut HsmDmaBuf) -> HsmResult<()>,
{
    let v = &RSA_2K_CRT_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let output = scope.dma_alloc_zeroed(RSA_2K_LEN)?;
        mod_exp(&mut *output).await?;
        corrupt_kat_output(output, negative)?;
        if &output[..] != v.k {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "RSA-2K CRT mod-exp KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }
        Ok(())
    })
    .await
}

/// Runs the ECDH P-384 (ECC CDH primitive) known-answer test.
///
/// `derive(out)` must write the x-coordinate of `d_iut * Q_cavs` for
/// [`ECDH_384_KAT`] into the 48-byte `out`, little-endian. The expected
/// `z_iut` is big-endian, so the output is compared reversed. `negative`
/// corrupts the output. Returns [`HsmError::SelfTestKatMismatch`] on a
/// mismatch, or any error surfaced by `derive` or the allocator.
pub async fn run_ecdh<P, F>(pal: &P, io: &P::Io, negative: bool, derive: F) -> HsmResult<()>
where
    P: HsmAlloc,
    F: AsyncFnOnce(&mut HsmDmaBuf) -> HsmResult<()>,
{
    let v = &ECDH_384_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let secret = scope.dma_alloc_zeroed(P384_FIELD_LEN)?;
        derive(&mut *secret).await?;
        corrupt_kat_output(secret, negative)?;
        if !secret.iter().rev().eq(v.z_iut.iter()) {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "ECDH P-384 KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }
        Ok(())
    })
    .await
}

/// Runs the ECDSA P-384 fixed-nonce sign known-answer test.
///
/// `sign(r, s)` must sign [`ECDSA_384_SIGN_KAT`]'s digest with its private
/// key and nonce `k`, writing the 48-byte `r` and `s` little-endian. The
/// fixed nonce makes the signature deterministic. `negative` corrupts `r`.
/// Returns [`HsmError::SelfTestKatMismatch`] on a mismatch, or any error
/// surfaced by `sign` or the allocator.
pub async fn run_ecdsa<P, F>(pal: &P, io: &P::Io, negative: bool, sign: F) -> HsmResult<()>
where
    P: HsmAlloc,
    F: AsyncFnOnce(&mut HsmDmaBuf, &mut HsmDmaBuf) -> HsmResult<()>,
{
    let v = &ECDSA_384_SIGN_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let r = scope.dma_alloc_zeroed(P384_FIELD_LEN)?;
        let s = scope.dma_alloc_zeroed(P384_FIELD_LEN)?;
        sign(&mut *r, &mut *s).await?;
        corrupt_kat_output(r, negative)?;
        if &r[..] != v.r || &s[..] != v.s {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "ECDSA P-384 sign KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }
        Ok(())
    })
    .await
}
