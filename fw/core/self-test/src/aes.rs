// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AES known-answer tests: CBC, ECB, KWP, GCM and XTS.

use tsra_fw_hsm_core_tracing::error;
use tsra_fw_hsm_pal_traits::HsmAes;
use tsra_fw_hsm_pal_traits::HsmAesGcm;
use tsra_fw_hsm_pal_traits::HsmAesKw;
use tsra_fw_hsm_pal_traits::HsmAesOp;
use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmScopedAlloc;

use crate::corrupt_kat_output;
use crate::vectors::AES_CBC_256_KAT;
use crate::vectors::AES_ECB_256_KAT;
use crate::vectors::AES_GCM_256_KAT;
use crate::vectors::AES_KWP_256_KAT;
use crate::vectors::AES_XTS_256_KAT;

/// Padded AAD length of the GCM vector's 16-byte AAD: `[0¹²⁸ | AAD]`, per
/// `tsra_fw_core_crypto_gcm_buf`.
const GCM_PADDED_AAD_LEN: usize = 32;

/// Offset of the AAD within its padded region.
const GCM_AAD_OFFSET: usize = 16;

/// Runs the AES-256-CBC known-answer test.
///
/// Encrypts the KAT plaintext and verifies the ciphertext, then decrypts the
/// ciphertext and verifies the plaintext. `negative` corrupts the encrypt
/// output. Returns [`HsmError::SelfTestKatMismatch`] on any mismatch, or any
/// error surfaced by the AES engine or allocator.
pub async fn run_aes_cbc<P>(pal: &P, io: &P::Io, negative: bool) -> HsmResult<()>
where
    P: HsmAlloc + HsmAes,
{
    let v = &AES_CBC_256_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        // The CBC path copies the IV into internal scratch, so the same `iv`
        // serves both directions.
        let key = scope.dma_alloc(v.key.len())?;
        key.copy_from_slice(v.key);
        let iv = scope.dma_alloc(v.iv.len())?;
        iv.copy_from_slice(v.iv);

        // ── Encrypt: plaintext → ciphertext, verify against the vector ──
        let pt = scope.dma_alloc(v.plaintext.len())?;
        pt.copy_from_slice(v.plaintext);
        let ct_out = scope.dma_alloc_zeroed(v.ciphertext.len())?;
        pal.aes_cbc_enc_dec(io, HsmAesOp::Encrypt, &*key, &*pt, &*iv, &mut *ct_out, None)
            .await?;
        corrupt_kat_output(ct_out, negative)?;
        // KAT vectors are public, fixed test data — a plain slice comparison is
        // correct; no constant-time compare is needed.
        if &ct_out[..] != v.ciphertext {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "AES-CBC encrypt KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        // ── Decrypt: ciphertext → plaintext, verify against the vector ──
        let ct = scope.dma_alloc(v.ciphertext.len())?;
        ct.copy_from_slice(v.ciphertext);
        let pt_out = scope.dma_alloc_zeroed(v.plaintext.len())?;
        pal.aes_cbc_enc_dec(io, HsmAesOp::Decrypt, &*key, &*ct, &*iv, &mut *pt_out, None)
            .await?;
        if &pt_out[..] != v.plaintext {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "AES-CBC decrypt KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}

/// Runs the AES-256-ECB known-answer test (decrypt direction).
///
/// Decrypts the KAT ciphertext and verifies the recovered plaintext.
/// `negative` corrupts the output. Returns
/// [`HsmError::SelfTestKatMismatch`] on a mismatch, or any error surfaced by
/// the AES engine or allocator.
pub async fn run_aes_ecb<P>(pal: &P, io: &P::Io, negative: bool) -> HsmResult<()>
where
    P: HsmAlloc + HsmAes,
{
    let v = &AES_ECB_256_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let key = scope.dma_alloc(v.key.len())?;
        key.copy_from_slice(v.key);
        let ct = scope.dma_alloc(v.ciphertext.len())?;
        ct.copy_from_slice(v.ciphertext);
        let pt_out = scope.dma_alloc_zeroed(v.plaintext.len())?;

        pal.aes_ecb_enc_dec(io, HsmAesOp::Decrypt, &*key, &*ct, &mut *pt_out)
            .await?;
        corrupt_kat_output(pt_out, negative)?;

        // KAT vectors are public, fixed test data — a plain slice comparison is
        // correct; no constant-time compare is needed.
        if &pt_out[..] != v.plaintext {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "AES-ECB decrypt KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}

/// Runs the AES-256 Key Wrap with Padding (RFC 5649) known-answer test.
///
/// Unwraps the KAT `wrapped` blob under the KAT `key` and verifies both the
/// recovered length (the Message Length Indicator) and the recovered
/// plaintext. This is the engine path the RSA-unwrap flow depends on.
/// `negative` corrupts the output. Returns
/// [`HsmError::SelfTestKatMismatch`] on a mismatch, or any error surfaced by
/// the AES engine or allocator.
pub async fn run_aes_kwp<P>(pal: &P, io: &P::Io, negative: bool) -> HsmResult<()>
where
    P: HsmAlloc + HsmAesKw,
{
    let v = &AES_KWP_256_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let key = scope.dma_alloc(v.key.len())?;
        key.copy_from_slice(v.key);
        let input = scope.dma_alloc(v.wrapped.len())?;
        input.copy_from_slice(v.wrapped);

        // Output must be at least `wrapped.len() - 8` (the AIV semiblock is
        // stripped). For this vector that equals the plaintext length.
        let out = scope.dma_alloc_zeroed(v.wrapped.len() - 8)?;
        let mli = pal
            .aes_kwp_unwrap(io, &*key, &*input, Some(&mut *out))
            .await?;
        corrupt_kat_output(out, negative)?;

        // KAT vectors are public, fixed test data — a plain slice comparison is
        // correct; no constant-time compare is needed.
        if mli != v.plaintext.len() || &out[..mli] != v.plaintext {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "AES-KWP unwrap KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}

/// Runs the AES-256-GCM known-answer test.
///
/// Encrypts `[padded AAD | plaintext]` and verifies the ciphertext and tag,
/// then decrypts the vector's ciphertext and tag and verifies the plaintext.
/// `negative` corrupts the encrypt tag. Returns
/// [`HsmError::SelfTestKatMismatch`] on any mismatch, or any error surfaced by
/// the AES engine or allocator.
pub async fn run_aes_gcm<P>(pal: &P, io: &P::Io, negative: bool) -> HsmResult<()>
where
    P: HsmAlloc + HsmAesGcm,
{
    let v = &AES_GCM_256_KAT;
    if v.aad.len() != GCM_PADDED_AAD_LEN - GCM_AAD_OFFSET {
        return Err(HsmError::InternalError);
    }

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        let key = scope.dma_alloc(v.key.len())?;
        key.copy_from_slice(v.key);
        let iv = scope.dma_alloc(v.iv.len())?;
        iv.copy_from_slice(v.iv);
        let len = GCM_PADDED_AAD_LEN + v.plaintext.len();

        // ── Encrypt: [padded AAD | plaintext] → ciphertext and tag ──
        let pt = scope.dma_alloc_zeroed(len)?;
        pt[GCM_AAD_OFFSET..GCM_PADDED_AAD_LEN].copy_from_slice(v.aad);
        pt[GCM_PADDED_AAD_LEN..].copy_from_slice(v.plaintext);
        let ct = scope.dma_alloc_zeroed(len)?;
        let tag = scope.dma_alloc_zeroed(v.tag.len())?;
        pal.gcm_encrypt(io, &*key, &*iv, v.aad.len(), &*pt, &mut *ct, &mut *tag)
            .await?;
        corrupt_kat_output(tag, negative)?;
        // KAT vectors are public, fixed test data: a plain comparison is
        // correct.
        if &ct[GCM_PADDED_AAD_LEN..] != v.ciphertext || &tag[..] != v.tag {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "bulk AES-GCM encrypt KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        // ── Decrypt: the vector's ciphertext and tag → plaintext ──
        ct[GCM_PADDED_AAD_LEN..].copy_from_slice(v.ciphertext);
        tag.copy_from_slice(v.tag);
        let out = scope.dma_alloc_zeroed(len)?;
        pal.gcm_decrypt(io, &*key, &*iv, v.aad.len(), &*tag, &*ct, &mut *out)
            .await?;
        if &out[GCM_PADDED_AAD_LEN..] != v.plaintext {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "bulk AES-GCM decrypt KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}

/// Runs the AES-256-XTS known-answer test with a platform-supplied cipher.
///
/// `xts(op, key1, key2, tweak, src, dst)` must run one XTS operation over the
/// whole of `src` into `dst` with the data unit length equal to the transfer
/// length. The test encrypts the plaintext and verifies the ciphertext, then
/// decrypts the vector's ciphertext and verifies the plaintext. `negative`
/// corrupts the encrypt output. Returns [`HsmError::SelfTestKatMismatch`] on
/// any mismatch, or any error surfaced by `xts` or the allocator.
pub async fn run_aes_xts<P, F>(pal: &P, io: &P::Io, negative: bool, mut xts: F) -> HsmResult<()>
where
    P: HsmAlloc,
    F: AsyncFnMut(HsmAesOp, &[u8], &[u8], &[u8], &HsmDmaBuf, &mut HsmDmaBuf) -> HsmResult<()>,
{
    let v = &AES_XTS_256_KAT;

    pal.alloc_scoped_async(io, async |scope| -> HsmResult<()> {
        // ── Encrypt: plaintext → ciphertext, verify against the vector ──
        let pt = scope.dma_alloc(v.plaintext.len())?;
        pt.copy_from_slice(v.plaintext);
        let ct = scope.dma_alloc_zeroed(v.ciphertext.len())?;
        xts(HsmAesOp::Encrypt, v.key1, v.key2, v.tweak, &*pt, &mut *ct).await?;
        corrupt_kat_output(ct, negative)?;
        if &ct[..] != v.ciphertext {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "bulk AES-XTS encrypt KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        // ── Decrypt: the vector's ciphertext → plaintext ──
        ct.copy_from_slice(v.ciphertext);
        let out = scope.dma_alloc_zeroed(v.plaintext.len())?;
        xts(HsmAesOp::Decrypt, v.key1, v.key2, v.tweak, &*ct, &mut *out).await?;
        if &out[..] != v.plaintext {
            error!(
                "selftest",
                HsmError::SelfTestKatMismatch,
                "bulk AES-XTS decrypt KAT mismatch"
            );
            return Err(HsmError::SelfTestKatMismatch);
        }

        Ok(())
    })
    .await
}
