// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key-derivation-function known-answer tests: HKDF and KBKDF.

use tsra_fw_hsm_core_tracing::error;
use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmHashAlgo;
use tsra_fw_hsm_pal_traits::HsmKdf;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmScopedAlloc;

use crate::corrupt_kat_output;
use crate::vectors::HKDF_SHA256_KAT;
use crate::vectors::KBKDF_SHA512_KAT;

/// Runs the HKDF (HMAC-SHA-256) known-answer test.
///
/// Performs HKDF-Extract (`salt` + `ikm` → PRK) then HKDF-Expand
/// (PRK + `info` → OKM) and compares the derived OKM against the vector.
/// `negative` corrupts the OKM. Returns [`HsmError::SelfTestKatMismatch`] on
/// a mismatch, or any error surfaced by the KDF path or allocator.
pub async fn run_hkdf<P>(pal: &P, io: &P::Io, negative: bool) -> HsmResult<()>
where
    P: HsmAlloc + HsmKdf,
{
    let v = &HKDF_SHA256_KAT;
    let algo = HsmHashAlgo::Sha256;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let salt = scope.dma_alloc(v.salt.len())?;
        salt.copy_from_slice(v.salt);
        let ikm = scope.dma_alloc(v.ikm.len())?;
        ikm.copy_from_slice(v.ikm);
        let prk = scope.dma_alloc_zeroed(algo.digest_len())?;

        // HKDF-Extract: PRK = HMAC-Hash(salt, IKM).
        pal.hkdf_extract(io, algo, Some(&*salt), &*ikm, Some(&mut *prk))
            .await?;

        // HKDF-Expand: OKM = Expand(PRK, info, L).
        let info = scope.dma_alloc(v.info.len())?;
        info.copy_from_slice(v.info);
        let okm = scope.dma_alloc_zeroed(v.okm.len())?;
        pal.hkdf_expand(io, algo, &*prk, Some(&*info), &mut *okm)
            .await?;
        corrupt_kat_output(okm, negative)?;

        // KAT vectors are public, fixed test data — a plain slice comparison is
        // correct; no constant-time compare is needed.
        if &okm[..] != v.okm {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "HKDF KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}

/// Runs the KBKDF (SP 800-108 counter mode, HMAC-SHA-512) known-answer test.
///
/// Derives output via [`sp800_108_kdf`](HsmKdf::sp800_108_kdf), the path the
/// `KbkdfCounterHmacDerive` DDI op uses, and compares it against the vector.
/// `negative` corrupts the output. Returns
/// [`HsmError::SelfTestKatMismatch`] on a mismatch, or any error surfaced by
/// the KDF path or allocator.
pub async fn run_kbkdf<P>(pal: &P, io: &P::Io, negative: bool) -> HsmResult<()>
where
    P: HsmAlloc + HsmKdf,
{
    let v = &KBKDF_SHA512_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let key = scope.dma_alloc(v.key.len())?;
        key.copy_from_slice(v.key);
        let label = scope.dma_alloc(v.label.len())?;
        label.copy_from_slice(v.label);
        let context = scope.dma_alloc(v.context.len())?;
        context.copy_from_slice(v.context);
        let okm = scope.dma_alloc_zeroed(v.okm.len())?;

        pal.sp800_108_kdf(
            io,
            HsmHashAlgo::Sha512,
            &*key,
            Some(&*label),
            Some(&*context),
            &mut *okm,
        )
        .await?;
        corrupt_kat_output(okm, negative)?;

        if &okm[..] != v.okm {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "KBKDF KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}
