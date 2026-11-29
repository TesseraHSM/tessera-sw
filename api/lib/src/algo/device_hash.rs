// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hashing on the device.
//!
//! [`HsmHashAlgo`] hashes on the host. [`HsmDeviceHashAlgo`] sends the
//! message to the HSM and returns the digest the HSM computed, for callers
//! that need the device's own hash implementation (for example to validate
//! it, or to keep a digest computation inside the module boundary). Use it
//! with [`HsmHasher`] like any other [`HsmHashOp`]:
//!
//! ```ignore
//! let mut algo = HsmDeviceHashAlgo::new(HsmHashAlgo::Sha256);
//! let digest = HsmHasher::hash_vec(&session, &mut algo, b"message")?;
//! ```
//!
//! The device takes one whole message per command, so there is no streaming
//! form. The session kind selects the command and its limits:
//!
//! | Session  | Command              | Functions                      | Message                                       |
//! |----------|----------------------|--------------------------------|-----------------------------------------------|
//! | Legacy   | MBOR `ShaDigest`     | SHA-1, SHA-2                   | at most [`HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN`] |
//! | Extended | TBOR `Hash`          | SHA-1, SHA-2, SHAKE128/256     | at most [`HSM_DEVICE_HASH_EX_MAX_MSG_LEN`]     |
//!
//! Firmware without SHA-1 support rejects it.

use super::*;

/// Largest message, in bytes, the device hashes in one call on a legacy
/// (MBOR) session.
pub const HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN: usize = 1024;

/// Largest message, in bytes, the device hashes in one call on an extended
/// (TBOR) session. It holds an ML-DSA-87 public key, so the device can
/// compute the ML-DSA `tr` of any public key.
pub const HSM_DEVICE_HASH_EX_MAX_MSG_LEN: usize = 3072;

/// Largest SHAKE output, in bytes, the device produces in one call.
pub const HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN: usize = 256;

/// A hash function the HSM computes on the device.
///
/// Implements [`HsmHashOp`] (single-shot only). See the
/// [module documentation](self) for the commands and limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmDeviceHashAlgo {
    hash: ddi::TborHashFn,
}

impl HsmDeviceHashAlgo {
    /// SHA-1 or SHA-2 computed on the device, on any session.
    pub fn new(algo: HsmHashAlgo) -> Self {
        Self {
            hash: ddi::TborHashFn::Sha(algo),
        }
    }

    /// The device hash `hash`, whose SHAKE output length (if any) the
    /// caller has kept within the device's range.
    pub(crate) fn from_fn(hash: ddi::TborHashFn) -> Self {
        Self { hash }
    }

    /// SHAKE128 producing `output_len` bytes, computed on the device.
    /// Extended sessions only.
    ///
    /// # Errors
    ///
    /// [`HsmError::InvalidArgument`] unless `output_len` is 1 to
    /// [`HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN`].
    pub fn shake128(output_len: usize) -> HsmResult<Self> {
        Ok(Self {
            hash: ddi::TborHashFn::Shake128(shake_len(output_len)?),
        })
    }

    /// SHAKE256 producing `output_len` bytes, computed on the device.
    /// Extended sessions only.
    ///
    /// # Errors
    ///
    /// [`HsmError::InvalidArgument`] unless `output_len` is 1 to
    /// [`HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN`].
    pub fn shake256(output_len: usize) -> HsmResult<Self> {
        Ok(Self {
            hash: ddi::TborHashFn::Shake256(shake_len(output_len)?),
        })
    }

    /// Output length in bytes.
    pub fn output_len(&self) -> usize {
        match self.hash {
            ddi::TborHashFn::Sha(HsmHashAlgo::Sha1) => 20,
            ddi::TborHashFn::Sha(HsmHashAlgo::Sha256) => 32,
            ddi::TborHashFn::Sha(HsmHashAlgo::Sha384) => 48,
            ddi::TborHashFn::Sha(HsmHashAlgo::Sha512) => 64,
            ddi::TborHashFn::Shake128(len) | ddi::TborHashFn::Shake256(len) => usize::from(len),
        }
    }

    /// Largest message, in bytes, the device hashes in one call on
    /// `session`: [`HSM_DEVICE_HASH_EX_MAX_MSG_LEN`] on an extended session,
    /// [`HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN`] on a legacy one.
    pub fn max_message_len(session: &HsmSession) -> usize {
        if session.is_ex() {
            HSM_DEVICE_HASH_EX_MAX_MSG_LEN
        } else {
            HSM_DEVICE_HASH_LEGACY_MAX_MSG_LEN
        }
    }

    /// Checks that `session` can hash `data` with this function.
    fn check(&self, session: &HsmSession, data: &[u8]) -> HsmResult<()> {
        if !session.is_ex() && !matches!(self.hash, ddi::TborHashFn::Sha(_)) {
            return Err(HsmError::UnsupportedAlgorithm);
        }
        if data.len() > Self::max_message_len(session) {
            return Err(HsmError::InvalidArgument);
        }
        Ok(())
    }
}

/// A SHAKE output length the device accepts.
fn shake_len(output_len: usize) -> HsmResult<u16> {
    if !(1..=HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN).contains(&output_len) {
        return Err(HsmError::InvalidArgument);
    }
    u16::try_from(output_len).map_err(|_| HsmError::InvalidArgument)
}

impl HsmHashOp for HsmDeviceHashAlgo {
    type Error = HsmError;

    /// Hashes `data` on the device.
    ///
    /// Returns the digest length, or the required length when `output` is
    /// `None`; a size query checks the request but does not reach the
    /// device.
    ///
    /// # Errors
    ///
    /// - [`HsmError::UnsupportedAlgorithm`] - SHAKE on a legacy session
    /// - [`HsmError::InvalidArgument`] - `data` is longer than
    ///   [`HsmDeviceHashAlgo::max_message_len`] for the session, or the
    ///   firmware rejects the function (for example SHA-1)
    /// - [`HsmError::BufferTooSmall`] - `output` is shorter than the digest
    /// - Any error returned by the device
    fn hash(
        &mut self,
        session: &HsmSession,
        data: &[u8],
        output: Option<&mut [u8]>,
    ) -> Result<usize, Self::Error> {
        self.check(session, data)?;
        let len = self.output_len();
        let Some(output) = output else {
            return Ok(len);
        };
        let output = output.get_mut(..len).ok_or(HsmError::BufferTooSmall)?;
        let digest = match self.hash {
            ddi::TborHashFn::Sha(algo) if !session.is_ex() => {
                ddi::sha_digest_mbor(session, algo, data)?
            }
            hash => ddi::hash_tbor(session, hash, data)?,
        };
        if digest.len() != len {
            return Err(HsmError::InternalError);
        }
        output.copy_from_slice(&digest);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shake_output_lengths_are_checked() {
        assert_eq!(
            HsmDeviceHashAlgo::shake128(0),
            Err(HsmError::InvalidArgument)
        );
        assert_eq!(
            HsmDeviceHashAlgo::shake256(HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN + 1),
            Err(HsmError::InvalidArgument)
        );
        let max = HsmDeviceHashAlgo::shake256(HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN).expect("SHAKE256");
        assert_eq!(max.output_len(), HSM_DEVICE_SHAKE_MAX_OUTPUT_LEN);
        assert_eq!(
            HsmDeviceHashAlgo::shake128(1).map(|algo| algo.output_len()),
            Ok(1)
        );
    }

    #[test]
    fn sha_output_lengths_match_the_functions() {
        for (algo, len) in [
            (HsmHashAlgo::Sha1, 20),
            (HsmHashAlgo::Sha256, 32),
            (HsmHashAlgo::Sha384, 48),
            (HsmHashAlgo::Sha512, 64),
        ] {
            assert_eq!(HsmDeviceHashAlgo::new(algo).output_len(), len);
        }
    }
}
