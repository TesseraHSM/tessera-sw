// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! HMAC-key decode path.
//!
//! Wraps a raw HMAC key into the caller-selected variable-length HMAC
//! vault kind ([`VarLenHmacSha256`](HsmVaultKeyKind::VarLenHmacSha256) /
//! `384` / `512`) and returns the [`DecodedKey`](super::DecodedKey) the
//! caller persists / masks.  The SHA variant is selected by the caller
//! (from the wire key class), **not** inferred from the key length.  The
//! key length must fall in the variant's range (SHA-256: 32–64, SHA-384:
//! 48–128, SHA-512: 64–128), the same bounds `HmacGenerateKey` and the KDF
//! commands enforce.  The check is made here rather than left to
//! `vault_key_create`, so every PAL rejects an out-of-range key the same
//! way.  The raw key is itself the vault material.

use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmVaultKeyKind;

use super::DecodedKey;

/// Returns the `[min, max]` key length for a `VarLenHmacSha*` `kind`.
fn key_len_range(kind: HsmVaultKeyKind) -> HsmResult<(usize, usize)> {
    match kind {
        HsmVaultKeyKind::VarLenHmacSha256 => Ok((32, 64)),
        HsmVaultKeyKind::VarLenHmacSha384 => Ok((48, 128)),
        HsmVaultKeyKind::VarLenHmacSha512 => Ok((64, 128)),
        _ => Err(HsmError::InvalidArg),
    }
}

/// Wrap a raw HMAC key into the caller-selected variable-length HMAC
/// vault `kind`.
///
/// `kind` must be one of the `VarLenHmacSha*` kinds (chosen from the wire
/// key class); any other kind is a caller contract violation. The key
/// material is passed through verbatim.
///
/// # Errors
/// - [`HsmError::InvalidArg`] — `kind` is not a `VarLenHmacSha*` kind.
/// - [`HsmError::InvalidKeyLength`] — the key length is outside the kind's
///   `[min, max]` range.
pub(super) fn decode(material: &HsmDmaBuf, kind: HsmVaultKeyKind) -> HsmResult<DecodedKey<'_>> {
    let (min, max) = key_len_range(kind)?;
    if !(min..=max).contains(&material.len()) {
        return Err(HsmError::InvalidKeyLength);
    }

    // Symmetric — no public key.
    Ok(DecodedKey {
        kind,
        material,
        pub_key: None,
    })
}
