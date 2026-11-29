// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-DSA (FIPS 204) signatures with keys the HSM generates and masks.
//!
//! The HSM keeps no ML-DSA keys: generation returns the private key masked
//! under the requested scope together with the public key, and every signing
//! call passes the masked key back. Available on TBOR (API revision 1.1 and
//! later) sessions only.
//!
//! As ECDSA signs a digest, the HSM signs the 64-byte message representative
//! `μ` (FIPS 204 external μ), which binds the message, the public key and the
//! context string: hashing a message with `tsra_crypto::HashAlgo::mldsa_mu`
//! gives the `μ` whose signature is a pure ML-DSA signature over it.
//!
//! The device can also compute `μ` itself (TBOR `Hash`, SHAKE256), for pure
//! ML-DSA ([`HsmMlDsaAlgo::mu`]), HashML-DSA ([`HsmMlDsaAlgo::prehash_mu`])
//! and the internal interface ([`HsmMlDsaAlgo::internal_mu`]), so that a
//! signature can be created or verified without any host-side hashing:
//!
//! ```ignore
//! let mu = HsmMlDsaAlgo::mu(&session, &public_key, b"context", message)?;
//! let valid = HsmMlDsaAlgo::verify(&session, &public_key, &mu, &signature)?;
//! ```

use tsra_ddi_tbor_types::MLDSA_HEDGE_DETERMINISTIC;
use tsra_ddi_tbor_types::MLDSA_HEDGE_PREFERRED;
use tsra_ddi_tbor_types::MLDSA_HEDGE_REQUIRED;
use tsra_ddi_tbor_types::MLDSA_KEY_KIND_44_SEED;
use tsra_ddi_tbor_types::MLDSA_KEY_KIND_65_SEED;
use tsra_ddi_tbor_types::MLDSA_KEY_KIND_87_SEED;

use super::*;

/// Length of the message representative `μ`.
pub const HSM_MLDSA_MU_LEN: usize = 64;

/// Longest FIPS 204 context string, in bytes.
pub const HSM_MLDSA_CONTEXT_MAX_LEN: usize = 255;

/// Longest `M'`, in bytes, whose `μ` the device computes: `tr ‖ M'` must
/// fit one TBOR `Hash` ([`HSM_DEVICE_HASH_EX_MAX_MSG_LEN`]). A pure ML-DSA
/// message can be at most this length less 2 and the context length.
pub const HSM_MLDSA_DEVICE_MU_MAX_LEN: usize = HSM_DEVICE_HASH_EX_MAX_MSG_LEN - HSM_MLDSA_MU_LEN;

/// Length of the private seed `ξ` that leads the masked private key.
const SEED_LEN: usize = 32;

/// ML-DSA parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HsmMlDsaParams {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl HsmMlDsaParams {
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// Encoded public key length: 1312, 1952 or 2592 bytes.
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Signature length: 2420, 3309 or 4627 bytes.
    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// The parameter set whose public keys are `len` bytes long.
    pub fn from_public_key_len(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.public_key_len() == len)
    }

    /// Expanded private key length: 2560, 4032 or 4896 bytes.
    fn expanded_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2560,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
        }
    }

    fn seed_kind(self) -> u8 {
        match self {
            Self::MlDsa44 => MLDSA_KEY_KIND_44_SEED,
            Self::MlDsa65 => MLDSA_KEY_KIND_65_SEED,
            Self::MlDsa87 => MLDSA_KEY_KIND_87_SEED,
        }
    }

    fn from_seed_kind(kind: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.seed_kind() == kind)
    }
}

/// How the HSM randomizes a signature, as PKCS #11's `CK_HEDGE_TYPE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HsmMlDsaHedge {
    /// Hedged or deterministic, as the HSM chooses; it signs hedged.
    #[default]
    Preferred,
    /// Hedged, or fail.
    Required,
    /// FIPS 204 deterministic signing, or fail: the same key and `μ`
    /// always give the same signature.
    Deterministic,
}

impl HsmMlDsaHedge {
    fn tbor(self) -> u8 {
        match self {
            Self::Preferred => MLDSA_HEDGE_PREFERRED,
            Self::Required => MLDSA_HEDGE_REQUIRED,
            Self::Deterministic => MLDSA_HEDGE_DETERMINISTIC,
        }
    }
}

/// The pre-hash functions of HashML-DSA (FIPS 204 section 5.4) the device
/// computes: those of its `Hash` command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HsmMlDsaPreHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHAKE128 with 256-bit output.
    Shake128,
    /// SHAKE256 with 512-bit output.
    Shake256,
}

impl HsmMlDsaPreHash {
    pub const ALL: [Self; 5] = [
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Shake128,
        Self::Shake256,
    ];

    /// Length of `PH(M)`: 32, 48 or 64 bytes for SHA-2, 32 for SHAKE128 and
    /// 64 for SHAKE256.
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake128 => 32,
            Self::Sha384 => 48,
            Self::Sha512 | Self::Shake256 => 64,
        }
    }

    /// The device hash that computes `PH(M)` (extended sessions; at most
    /// [`HSM_DEVICE_HASH_EX_MAX_MSG_LEN`] bytes of message).
    pub fn device_hash_algo(self) -> HsmDeviceHashAlgo {
        match self {
            Self::Sha256 => HsmDeviceHashAlgo::new(HsmHashAlgo::Sha256),
            Self::Sha384 => HsmDeviceHashAlgo::new(HsmHashAlgo::Sha384),
            Self::Sha512 => HsmDeviceHashAlgo::new(HsmHashAlgo::Sha512),
            Self::Shake128 => HsmDeviceHashAlgo::from_fn(ddi::TborHashFn::Shake128(32)),
            Self::Shake256 => HsmDeviceHashAlgo::from_fn(ddi::TborHashFn::Shake256(64)),
        }
    }

    /// DER encoding of the function's OID, `2.16.840.1.101.3.4.2.x`.
    fn oid(self) -> [u8; 11] {
        let last = match self {
            Self::Sha256 => 0x01,
            Self::Sha384 => 0x02,
            Self::Sha512 => 0x03,
            Self::Shake128 => 0x0B,
            Self::Shake256 => 0x0C,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }
}

/// The `M'` prefix `domain ‖ len(ctx) ‖ ctx` of FIPS 204 Algorithms 2 and 4.
fn domain_prefix(domain: u8, context: &[u8]) -> HsmResult<Vec<u8>> {
    if context.len() > HSM_MLDSA_CONTEXT_MAX_LEN {
        return Err(HsmError::InvalidArgument);
    }
    let mut prefix = Vec::with_capacity(2 + context.len());
    prefix.push(domain);
    prefix.push(u8::try_from(context.len()).map_err(|_| HsmError::InvalidArgument)?);
    prefix.extend_from_slice(context);
    Ok(prefix)
}

/// An ML-DSA key pair the HSM generated.
#[derive(Clone)]
pub struct HsmMlDsaKeyPair {
    /// The private key, masked by the HSM; pass it back to sign.
    pub masked_key: Vec<u8>,
    /// The FIPS 204 encoded public key.
    pub public_key: Vec<u8>,
}

/// ML-DSA operations with caller-held masked private keys.
pub struct HsmMlDsaAlgo;

impl HsmMlDsaAlgo {
    /// Generates a key pair whose private key is masked under `scope`.
    pub fn generate_masked(
        session: &HsmSession,
        params: HsmMlDsaParams,
        scope: HsmKeyScope,
    ) -> HsmResult<HsmMlDsaKeyPair> {
        require_tbor(session)?;
        let (masked_key, public_key) =
            ddi::mldsa_generate_key(session, params.seed_kind(), scope as u8)?;
        // The device selects the masking key from the scope, so confirm the
        // blob records the scope and parameter set requested.
        if Self::masked_key_info(&masked_key)? != (scope, params)
            || public_key.len() != params.public_key_len()
        {
            return Err(HsmError::InvalidKeyProps);
        }
        Ok(HsmMlDsaKeyPair {
            masked_key,
            public_key,
        })
    }

    /// The scope and parameter set of a masked ML-DSA private key.
    ///
    /// Validates framing and metadata, not authenticity; see
    /// [`Self::authenticate_masked`].
    pub fn masked_key_info(masked_key: &[u8]) -> HsmResult<(HsmKeyScope, HsmMlDsaParams)> {
        let info = ddi::HsmMaskedKey::pqc_info(masked_key)?;
        let params = HsmMlDsaParams::from_seed_kind(info.kind).ok_or(HsmError::InvalidKey)?;
        if !info.can_sign || info.payload_len != SEED_LEN + params.expanded_key_len() {
            return Err(HsmError::InvalidKey);
        }
        Ok((HsmKeyScope::from_u8(info.scope)?, params))
    }

    /// Authenticates a masked private key on the device without using it.
    pub fn authenticate_masked(session: &HsmSession, masked_key: &[u8]) -> HsmResult<()> {
        require_tbor(session)?;
        Self::masked_key_info(masked_key)?;
        ddi::verify_key_tbor(session, masked_key)
    }

    /// Signs the message representative `mu` with a masked private key.
    ///
    /// Returns the signature length, or the required length when
    /// `signature` is absent; a size query does not reach the device.
    pub fn sign_masked(
        session: &HsmSession,
        masked_key: &[u8],
        mu: &[u8],
        hedge: HsmMlDsaHedge,
        signature: Option<&mut [u8]>,
    ) -> HsmResult<usize> {
        require_tbor(session)?;
        if mu.len() != HSM_MLDSA_MU_LEN {
            return Err(HsmError::InvalidArgument);
        }
        let (_, params) = Self::masked_key_info(masked_key)?;
        let len = params.signature_len();
        let Some(signature) = signature else {
            return Ok(len);
        };
        let out = signature.get_mut(..len).ok_or(HsmError::BufferTooSmall)?;
        let produced = ddi::mldsa_sign(session, masked_key, mu, hedge.tbor())?;
        if produced.len() != len {
            return Err(HsmError::InternalError);
        }
        out.copy_from_slice(&produced);
        Ok(len)
    }

    /// Verifies a signature over `mu` on the device; an invalid signature
    /// is `Ok(false)`.
    ///
    /// `mu` comes from the caller (external μ) or from the device:
    /// [`Self::mu`] for a pure ML-DSA signature over a message and context
    /// string, [`Self::prehash_mu`] for HashML-DSA, [`Self::internal_mu`]
    /// for the internal interface.
    pub fn verify(
        session: &HsmSession,
        public_key: &[u8],
        mu: &[u8],
        signature: &[u8],
    ) -> HsmResult<bool> {
        require_tbor(session)?;
        let params =
            HsmMlDsaParams::from_public_key_len(public_key.len()).ok_or(HsmError::InvalidKey)?;
        if mu.len() != HSM_MLDSA_MU_LEN {
            return Err(HsmError::InvalidArgument);
        }
        if signature.len() != params.signature_len() {
            return Ok(false);
        }
        ddi::mldsa_verify(session, public_key, mu, signature)
    }

    /// Computes on the device the `μ` of a pure ML-DSA signature over
    /// `message` with the context string `context` (FIPS 204 Algorithms 2
    /// and 3: `M' = 0 ‖ len(ctx) ‖ ctx ‖ M`).
    ///
    /// # Errors
    ///
    /// - [`HsmError::UnsupportedApiRevision`] - not an extended session
    /// - [`HsmError::InvalidKey`] - `public_key` has no parameter set's length
    /// - [`HsmError::InvalidArgument`] - `context` is longer than
    ///   [`HSM_MLDSA_CONTEXT_MAX_LEN`], or `M'` longer than
    ///   [`HSM_MLDSA_DEVICE_MU_MAX_LEN`]
    pub fn mu(
        session: &HsmSession,
        public_key: &[u8],
        context: &[u8],
        message: &[u8],
    ) -> HsmResult<Vec<u8>> {
        let mut m_prime = domain_prefix(0, context)?;
        m_prime.extend_from_slice(message);
        Self::internal_mu(session, public_key, &m_prime)
    }

    /// Computes on the device the `μ` of a HashML-DSA signature with the
    /// context string `context` over a message whose `pre_hash` digest is
    /// `digest` (FIPS 204 Algorithms 4 and 5:
    /// `M' = 1 ‖ len(ctx) ‖ ctx ‖ OID(PH) ‖ PH(M)`). The device computes
    /// `PH(M)` with [`HsmMlDsaPreHash::device_hash_algo`].
    ///
    /// # Errors
    ///
    /// As [`Self::mu`], and [`HsmError::InvalidArgument`] if `digest` is not
    /// [`HsmMlDsaPreHash::digest_len`] bytes.
    pub fn prehash_mu(
        session: &HsmSession,
        public_key: &[u8],
        context: &[u8],
        pre_hash: HsmMlDsaPreHash,
        digest: &[u8],
    ) -> HsmResult<Vec<u8>> {
        if digest.len() != pre_hash.digest_len() {
            return Err(HsmError::InvalidArgument);
        }
        let mut m_prime = domain_prefix(1, context)?;
        m_prime.extend_from_slice(&pre_hash.oid());
        m_prime.extend_from_slice(digest);
        Self::internal_mu(session, public_key, &m_prime)
    }

    /// Computes on the device the `μ` of `M'` as given, the message
    /// representative of ML-DSA.Sign_internal and ML-DSA.Verify_internal
    /// (FIPS 204 Algorithms 7 and 8): `tr = SHAKE256(pk, 64)`,
    /// `μ = SHAKE256(tr ‖ M', 64)`.
    ///
    /// # Errors
    ///
    /// - [`HsmError::UnsupportedApiRevision`] - not an extended session
    /// - [`HsmError::InvalidKey`] - `public_key` has no parameter set's length
    /// - [`HsmError::InvalidArgument`] - `m_prime` is longer than
    ///   [`HSM_MLDSA_DEVICE_MU_MAX_LEN`]
    pub fn internal_mu(
        session: &HsmSession,
        public_key: &[u8],
        m_prime: &[u8],
    ) -> HsmResult<Vec<u8>> {
        require_tbor(session)?;
        HsmMlDsaParams::from_public_key_len(public_key.len()).ok_or(HsmError::InvalidKey)?;
        if m_prime.len() > HSM_MLDSA_DEVICE_MU_MAX_LEN {
            return Err(HsmError::InvalidArgument);
        }
        let mut shake = HsmDeviceHashAlgo::shake256(HSM_MLDSA_MU_LEN)?;
        let mut input = HsmHasher::hash_vec(session, &mut shake, public_key)?;
        input.extend_from_slice(m_prime);
        HsmHasher::hash_vec(session, &mut shake, &input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m_prime_prefixes_follow_fips_204() {
        assert_eq!(domain_prefix(0, b"ab"), Ok(vec![0, 2, b'a', b'b']));
        assert_eq!(domain_prefix(1, &[]), Ok(vec![1, 0]));
        let longest = [0u8; HSM_MLDSA_CONTEXT_MAX_LEN];
        assert_eq!(domain_prefix(0, &longest).map(|p| p.len()), Ok(257));
        assert_eq!(
            domain_prefix(0, &[0; HSM_MLDSA_CONTEXT_MAX_LEN + 1]),
            Err(HsmError::InvalidArgument)
        );
        assert_eq!(HSM_MLDSA_DEVICE_MU_MAX_LEN, 3008);
    }

    #[test]
    fn pre_hash_functions_match_their_digests() {
        for pre_hash in HsmMlDsaPreHash::ALL {
            assert_eq!(
                pre_hash.device_hash_algo().output_len(),
                pre_hash.digest_len(),
                "{pre_hash:?}"
            );
            assert_eq!(
                &pre_hash.oid()[..10],
                &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02]
            );
        }
    }
}
