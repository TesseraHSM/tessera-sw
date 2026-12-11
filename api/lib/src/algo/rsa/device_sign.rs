// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RSA signatures over messages the HSM hashes and pads.

use tsra_ddi_tbor_types::RSA_HASH_SHA256;
use tsra_ddi_tbor_types::RSA_HASH_SHA384;
use tsra_ddi_tbor_types::RSA_HASH_SHA512;
use tsra_ddi_tbor_types::RSA_PADDING_PKCS1_V15;
use tsra_ddi_tbor_types::RSA_PADDING_PSS;

use super::*;

/// Largest message, in bytes, [`HsmRsaDeviceHashSignAlgo`] signs.
pub const HSM_RSA_DEVICE_SIGN_MAX_MSG_LEN: usize = 8192;

/// RSA signing in which the HSM hashes the message, applies the
/// RSASSA-PKCS1-v1_5 or RSASSA-PSS encoding and performs the private-key
/// operation: everything happens on the device (TBOR `RsaSign`).
///
/// [`HsmRsaHashSignAlgo`] (and [`HsmRsaSignAlgo`], which takes a digest)
/// hash and pad on the host and use the device only for the RSA private-key
/// operation. `HsmRsaDeviceHashSignAlgo` keeps the message digest and the
/// encoding inside the HSM:
///
/// - hashes: SHA-256, SHA-384 and SHA-512;
/// - PSS: MGF1 with the message hash and trailer field `0xBC`; the device
///   draws the salt, of the exact length requested, at most `k - hLen - 2`
///   bytes for a `k`-byte modulus;
/// - messages of at most [`HSM_RSA_DEVICE_SIGN_MAX_MSG_LEN`] bytes, empty
///   included.
///
/// Extended (TBOR) sessions only. Signing only: verify with
/// [`HsmRsaHashSignAlgo`] and the public key.
pub struct HsmRsaDeviceHashSignAlgo {
    padding: HsmRsaSignPadding,
    hash_algo: HsmHashAlgo,
    salt_len: usize,
}

impl HsmRsaDeviceHashSignAlgo {
    /// RSASSA-PKCS1-v1_5 over `hash_algo`.
    pub fn with_pkcs1_padding(hash_algo: HsmHashAlgo) -> Self {
        Self {
            padding: HsmRsaSignPadding::Pkcs1,
            hash_algo,
            salt_len: 0,
        }
    }

    /// RSASSA-PSS over `hash_algo` (MGF1 with the same hash) with a
    /// `salt_len`-byte salt drawn by the device.
    pub fn with_pss_padding(hash_algo: HsmHashAlgo, salt_len: usize) -> Self {
        Self {
            padding: HsmRsaSignPadding::Pss,
            hash_algo,
            salt_len,
        }
    }

    /// The TBOR `RsaSign` padding, hash and salt-length fields for a
    /// `modulus_len`-byte key, after checking them.
    fn wire(&self, modulus_len: usize) -> HsmResult<(u8, u8, Option<u16>)> {
        let (hash, hash_len) = match self.hash_algo {
            HsmHashAlgo::Sha256 => (RSA_HASH_SHA256, 32),
            HsmHashAlgo::Sha384 => (RSA_HASH_SHA384, 48),
            HsmHashAlgo::Sha512 => (RSA_HASH_SHA512, 64),
            HsmHashAlgo::Sha1 => return Err(HsmError::UnsupportedAlgorithm),
        };
        match self.padding {
            HsmRsaSignPadding::Pkcs1 => Ok((RSA_PADDING_PKCS1_V15, hash, None)),
            HsmRsaSignPadding::Pss => {
                // EMSA-PSS bound: emLen - hLen - 2, with emLen the modulus
                // length for the 2048/3072/4096-bit keys the device holds.
                let max_salt = modulus_len.saturating_sub(hash_len + 2);
                if self.salt_len > max_salt {
                    return Err(HsmError::InvalidArgument);
                }
                let salt_len =
                    u16::try_from(self.salt_len).map_err(|_| HsmError::InvalidArgument)?;
                Ok((RSA_PADDING_PSS, hash, Some(salt_len)))
            }
        }
    }
}

impl HsmSignOp for HsmRsaDeviceHashSignAlgo {
    type Key = HsmRsaPrivateKey;
    type Error = HsmError;

    /// Signs `data`, the message itself (not a digest), on the device.
    ///
    /// Returns the signature length (the modulus length), or the required
    /// length when `signature` is `None`; a size query checks the request
    /// but does not reach the device. A larger buffer receives the
    /// signature at its start.
    ///
    /// # Errors
    ///
    /// - [`HsmError::UnsupportedAlgorithm`] - a legacy session, or SHA-1
    /// - [`HsmError::InvalidKey`] - the key cannot sign
    /// - [`HsmError::InvalidArgument`] - `data` is longer than
    ///   [`HSM_RSA_DEVICE_SIGN_MAX_MSG_LEN`], or the PSS salt exceeds the
    ///   EMSA-PSS bound for the key
    /// - [`HsmError::BufferTooSmall`] - `signature` is shorter than the
    ///   modulus
    /// - Any error returned by the device
    fn sign(
        &mut self,
        key: &Self::Key,
        data: &[u8],
        signature: Option<&mut [u8]>,
    ) -> Result<usize, Self::Error> {
        if !key.session().is_ex() {
            return Err(HsmError::UnsupportedAlgorithm);
        }
        if !key.can_sign() {
            return Err(HsmError::InvalidKey);
        }
        if data.len() > HSM_RSA_DEVICE_SIGN_MAX_MSG_LEN {
            return Err(HsmError::InvalidArgument);
        }
        let len = key.size();
        let (padding, hash, salt_len) = self.wire(len)?;
        let Some(signature) = signature else {
            return Ok(len);
        };
        ddi::rsa_sign_message_tbor(key, padding, hash, salt_len, data, signature)
    }
}
