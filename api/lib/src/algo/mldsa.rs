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

use tsra_ddi_tbor_types::MLDSA_HEDGE_DETERMINISTIC;
use tsra_ddi_tbor_types::MLDSA_HEDGE_PREFERRED;
use tsra_ddi_tbor_types::MLDSA_HEDGE_REQUIRED;
use tsra_ddi_tbor_types::MLDSA_KEY_KIND_44_SEED;
use tsra_ddi_tbor_types::MLDSA_KEY_KIND_65_SEED;
use tsra_ddi_tbor_types::MLDSA_KEY_KIND_87_SEED;

use super::*;

/// Length of the message representative `μ`.
pub const HSM_MLDSA_MU_LEN: usize = 64;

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
}
