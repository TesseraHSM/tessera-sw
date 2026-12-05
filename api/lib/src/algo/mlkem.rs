// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-KEM (FIPS 203) key encapsulation with keys the HSM generates and masks.
//!
//! As for ML-DSA, the HSM keeps no ML-KEM keys: generation returns the
//! decapsulation key masked under the requested scope together with the
//! encapsulation (public) key. Encapsulation and decapsulation leave the
//! 32-byte shared secret in the HSM, masked, as an [`HsmGenericSecretKey`]
//! that derives keys (for example with [`HsmHkdfAlgo`]). Available on TBOR
//! (API revision 1.1 and later) sessions only.

use tsra_ddi_tbor_types::MLKEM_KEY_KIND_512_SEED;
use tsra_ddi_tbor_types::MLKEM_KEY_KIND_768_SEED;
use tsra_ddi_tbor_types::MLKEM_KEY_KIND_1024_SEED;

use super::*;

/// Size of an ML-KEM shared secret, in bits.
pub const HSM_MLKEM_SHARED_SECRET_BITS: u32 = 256;

/// Length of the `d ‖ z` seed that leads the masked decapsulation key.
const SEED_LEN: usize = 64;

/// ML-KEM parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HsmMlKemParams {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl HsmMlKemParams {
    pub const ALL: [Self; 3] = [Self::MlKem512, Self::MlKem768, Self::MlKem1024];

    /// Encapsulation (public) key length: 800, 1184 or 1568 bytes.
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    /// Ciphertext length: 768, 1088 or 1568 bytes.
    pub fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem512 => 768,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    /// The parameter set whose encapsulation keys are `len` bytes long.
    pub fn from_public_key_len(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.public_key_len() == len)
    }

    /// Expanded decapsulation key length: 1632, 2400 or 3168 bytes.
    fn expanded_key_len(self) -> usize {
        match self {
            Self::MlKem512 => 1632,
            Self::MlKem768 => 2400,
            Self::MlKem1024 => 3168,
        }
    }

    fn seed_kind(self) -> u8 {
        match self {
            Self::MlKem512 => MLKEM_KEY_KIND_512_SEED,
            Self::MlKem768 => MLKEM_KEY_KIND_768_SEED,
            Self::MlKem1024 => MLKEM_KEY_KIND_1024_SEED,
        }
    }

    fn from_seed_kind(kind: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.seed_kind() == kind)
    }
}

/// An ML-KEM key pair the HSM generated.
#[derive(Clone)]
pub struct HsmMlKemKeyPair {
    /// The decapsulation key, masked by the HSM; pass it back to
    /// decapsulate.
    pub masked_key: Vec<u8>,
    /// The FIPS 203 encoded encapsulation key.
    pub public_key: Vec<u8>,
}

/// ML-KEM operations with caller-held masked decapsulation keys.
pub struct HsmMlKemAlgo;

impl HsmMlKemAlgo {
    /// Generates a key pair whose decapsulation key is masked under `scope`.
    pub fn generate_masked(
        session: &HsmSession,
        params: HsmMlKemParams,
        scope: HsmKeyScope,
    ) -> HsmResult<HsmMlKemKeyPair> {
        require_tbor(session)?;
        let (masked_key, public_key) =
            ddi::mlkem_generate_key(session, params.seed_kind(), scope as u8)?;
        if Self::masked_key_info(&masked_key)? != (scope, params)
            || public_key.len() != params.public_key_len()
        {
            return Err(HsmError::InvalidKeyProps);
        }
        Ok(HsmMlKemKeyPair {
            masked_key,
            public_key,
        })
    }

    /// The scope and parameter set of a masked ML-KEM decapsulation key.
    ///
    /// Validates framing and metadata, not authenticity; see
    /// [`Self::authenticate_masked`].
    pub fn masked_key_info(masked_key: &[u8]) -> HsmResult<(HsmKeyScope, HsmMlKemParams)> {
        let info = ddi::HsmMaskedKey::pqc_info(masked_key)?;
        let params = HsmMlKemParams::from_seed_kind(info.kind).ok_or(HsmError::InvalidKey)?;
        if !info.can_derive || info.payload_len != SEED_LEN + params.expanded_key_len() {
            return Err(HsmError::InvalidKey);
        }
        Ok((HsmKeyScope::from_u8(info.scope)?, params))
    }

    /// Authenticates a masked decapsulation key on the device without
    /// using it.
    pub fn authenticate_masked(session: &HsmSession, masked_key: &[u8]) -> HsmResult<()> {
        require_tbor(session)?;
        Self::masked_key_info(masked_key)?;
        ddi::verify_key_tbor(session, masked_key)
    }

    /// Encapsulates to `public_key`. Returns the ciphertext and the shared
    /// secret, masked under `scope`.
    pub fn encapsulate(
        session: &HsmSession,
        public_key: &[u8],
        scope: HsmKeyScope,
    ) -> HsmResult<(Vec<u8>, HsmGenericSecretKey)> {
        require_tbor(session)?;
        let params =
            HsmMlKemParams::from_public_key_len(public_key.len()).ok_or(HsmError::InvalidKey)?;
        let (ciphertext, masked_secret) = ddi::mlkem_encapsulate(session, public_key, scope as u8)?;
        if ciphertext.len() != params.ciphertext_len() {
            return Err(HsmError::InternalError);
        }
        Ok((ciphertext, shared_secret(session, masked_secret, scope)?))
    }

    /// Decapsulates `ciphertext` with a masked decapsulation key, returning
    /// the shared secret masked under `scope`. ML-KEM rejects implicitly: a
    /// ciphertext that does not decrypt yields an unrelated secret, not an
    /// error.
    pub fn decapsulate_masked(
        session: &HsmSession,
        masked_key: &[u8],
        ciphertext: &[u8],
        scope: HsmKeyScope,
    ) -> HsmResult<HsmGenericSecretKey> {
        require_tbor(session)?;
        let (_, params) = Self::masked_key_info(masked_key)?;
        if ciphertext.len() != params.ciphertext_len() {
            return Err(HsmError::InvalidArgument);
        }
        let masked_secret = ddi::mlkem_decapsulate(session, masked_key, ciphertext, scope as u8)?;
        shared_secret(session, masked_secret, scope)
    }
}

/// Wraps a masked ML-KEM shared secret as a derive-only secret key.
///
/// Firmware with known issue 2.2 masks the secret under its decapsulation
/// key's seed kind, which no KDF accepts; that is reported as
/// [`HsmError::UnsupportedKeyOperation`].
fn shared_secret(
    session: &HsmSession,
    masked_secret: Vec<u8>,
    scope: HsmKeyScope,
) -> HsmResult<HsmGenericSecretKey> {
    let info = ddi::HsmMaskedKey::pqc_info(&masked_secret)?;
    if HsmMlKemParams::from_seed_kind(info.kind).is_some() {
        return Err(HsmError::UnsupportedKeyOperation);
    }
    ddi::HsmMaskedKey::verify_scope(&masked_secret, scope as u8)?;
    let props = ddi::HsmMaskedKey::to_key_props(&masked_secret)?;
    if props.kind() != HsmKeyKind::SharedSecret
        || props.bits() != HSM_MLKEM_SHARED_SECRET_BITS
        || !props.can_derive()
    {
        return Err(HsmError::InvalidKeyProps);
    }
    Ok(HsmGenericSecretKey::new(
        session.clone(),
        props,
        ddi::HsmKeyHandle::Unpinned,
    ))
}
