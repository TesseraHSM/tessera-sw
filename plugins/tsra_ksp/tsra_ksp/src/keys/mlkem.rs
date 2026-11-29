// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-KEM (FIPS 203) keys.
//!
//! As for ML-DSA, the HSM keeps no ML-KEM keys: the decapsulation key is
//! HSM-masked and stored with its encapsulation (public) key, which the
//! device cannot recompute from the masked blob. A key opened or imported
//! with a claimed public key therefore passes a pairwise consistency test
//! first (the masked key must decapsulate what the HSM encapsulates to the
//! public key), so a substituted public key, which would hand the secrets
//! of every sender to its owner, is refused.
//!
//! Shared secrets never leave the HSM in plaintext. Encapsulation and
//! decapsulation return them masked under the session's masking key, in a
//! `TsraMaskedKeyBlob` for an HKDF key-derivation key: `NCryptImportKey`
//! turns it into a key handle and `NCryptKeyDerivation` derives AES or HMAC
//! keys from it. Like an ECDH secret handle, a shared secret is usable only
//! while the provider's HSM session lasts.
//!
//! Firmware with known issue 2.2 masks shared secrets so that no KDF
//! accepts them. The provider probes for it once per connection ([`probe`])
//! and offers ML-KEM only where shared secrets derive keys.

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use tsra_api::*;

use super::derive::SecretMaterial;
use super::derive::device_check_value;
use super::pairwise;
use crate::algorithms::Algorithm;
use crate::algorithms::Kdf;
use crate::algorithms::MlKemSet;
use crate::algorithms::SessionMode;
use crate::blob::MaskedKeyBlob;
use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;

/// The key-derivation key a shared secret becomes.
pub const SECRET_ALGORITHM: Algorithm = Algorithm::Kdf(Kdf::Hkdf);

/// Length of a masked shared secret, as the HSM last returned one (a TBOR
/// masked 256-bit secret), so size queries track the device format.
static MASKED_SECRET_LEN: AtomicUsize = AtomicUsize::new(264);

/// Length of the `TsraMaskedKeyBlob` a shared secret is returned in
/// (`KEMSharedSecretLength`).
pub fn secret_blob_len() -> usize {
    MaskedKeyBlob::encoded_len(
        SECRET_ALGORITHM,
        MASKED_SECRET_LEN.load(Ordering::Relaxed),
        0,
    )
}

/// The `TsraMaskedKeyBlob` for a shared secret.
pub fn secret_blob(mode: SessionMode, secret: &SecretMaterial) -> KspResult<Vec<u8>> {
    let masked = secret.masked()?;
    MASKED_SECRET_LEN.store(masked.len(), Ordering::Relaxed);
    Ok(MaskedKeyBlob {
        algorithm: SECRET_ALGORITHM,
        mode,
        aes_flavor: 0,
        masked,
        public: Vec::new(),
    }
    .encode())
}

/// Whether the HSM's ML-KEM shared secrets derive keys: an encapsulation
/// to a fresh ML-KEM-512 key. Firmware with known issue 2.2 masks the
/// secret under the key's seed kind, which no KDF accepts.
pub fn probe(session: &HsmSession) -> KspResult<bool> {
    let pair =
        HsmMlKemAlgo::generate_masked(session, HsmMlKemParams::MlKem512, HsmKeyScope::Session)?;
    match HsmMlKemAlgo::encapsulate(session, &pair.public_key, HsmKeyScope::Session) {
        Ok(_) => Ok(true),
        Err(HsmError::UnsupportedKeyOperation) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// An ML-KEM key: the HSM-masked decapsulation key (absent for public-only
/// keys) and the FIPS 203 encoded encapsulation key.
pub struct MlKemMaterial {
    pub set: MlKemSet,
    pub masked: Option<Vec<u8>>,
    pub public: Vec<u8>,
}

fn params(set: MlKemSet) -> HsmMlKemParams {
    match set {
        MlKemSet::MlKem512 => HsmMlKemParams::MlKem512,
        MlKemSet::MlKem768 => HsmMlKemParams::MlKem768,
        MlKemSet::MlKem1024 => HsmMlKemParams::MlKem1024,
    }
}

fn set_of(params: HsmMlKemParams) -> MlKemSet {
    match params {
        HsmMlKemParams::MlKem512 => MlKemSet::MlKem512,
        HsmMlKemParams::MlKem768 => MlKemSet::MlKem768,
        HsmMlKemParams::MlKem1024 => MlKemSet::MlKem1024,
    }
}

impl MlKemMaterial {
    /// Generates a key pair in the HSM, masked under the partition-local
    /// masking key so it outlives the session.
    pub fn generate(session: &HsmSession, set: MlKemSet) -> KspResult<Self> {
        let pair = HsmMlKemAlgo::generate_masked(session, params(set), HsmKeyScope::Local)?;
        Ok(Self {
            set,
            masked: Some(pair.masked_key),
            public: pair.public_key,
        })
    }

    /// A key from its masked decapsulation key and claimed public key,
    /// after the pairwise consistency test.
    pub fn from_masked(device: &Device, masked: &[u8], public: &[u8]) -> KspResult<Self> {
        let (_, params) =
            HsmMlKemAlgo::masked_key_info(masked).map_err(|_| KspError::KeysetEntryBad)?;
        let set = set_of(params);
        if public.len() != set.public_key_len() {
            return Err(KspError::KeysetEntryBad);
        }
        let key = Self {
            set,
            masked: Some(masked.to_vec()),
            public: public.to_vec(),
        };
        key.check_pair(device)?;
        Ok(key)
    }

    /// A public-only key. The HSM checks the key's encoding (FIPS 203
    /// modulus check) when it encapsulates to it.
    pub fn from_public(public: &[u8]) -> KspResult<Self> {
        let set = MlKemSet::from_public_key_len(public.len()).ok_or(KspError::BadKey)?;
        Ok(Self {
            set,
            masked: None,
            public: public.to_vec(),
        })
    }

    pub fn masked(&self) -> KspResult<Vec<u8>> {
        self.masked.clone().ok_or(KspError::NotSupported)
    }

    /// Encapsulates a fresh shared secret to the public key; returns the
    /// ciphertext and the secret, which stays in the HSM.
    pub fn encapsulate(&self, session: &HsmSession) -> KspResult<(Vec<u8>, SecretMaterial)> {
        let (ciphertext, secret) =
            HsmMlKemAlgo::encapsulate(session, &self.public, HsmKeyScope::Session)?;
        Ok((ciphertext, SecretMaterial { secret }))
    }

    /// Decapsulates `ciphertext`. ML-KEM rejects implicitly: a ciphertext
    /// that was not made for this key yields an unrelated secret, not an
    /// error.
    pub fn decapsulate(
        &self,
        session: &HsmSession,
        ciphertext: &[u8],
    ) -> KspResult<SecretMaterial> {
        let masked = self.masked.as_deref().ok_or(KspError::NotSupported)?;
        if ciphertext.len() != self.set.ciphertext_len() {
            return Err(KspError::InvalidParameter);
        }
        let secret =
            HsmMlKemAlgo::decapsulate_masked(session, masked, ciphertext, HsmKeyScope::Session)?;
        Ok(SecretMaterial { secret })
    }

    /// Refuses a public key the masked decapsulation key does not match:
    /// the key must decapsulate the secret the HSM encapsulates to the
    /// public key, compared through keys derived from both.
    fn check_pair(&self, device: &Device) -> KspResult<()> {
        let masked = self.masked.as_deref().ok_or(KspError::Internal)?;
        pairwise::check(masked, &self.public, || {
            let session = &device.session;
            let (ciphertext, sent) = self.encapsulate(session)?;
            let received = self.decapsulate(session, &ciphertext)?;
            if device_check_value(device, &sent.secret)?
                != device_check_value(device, &received.secret)?
            {
                tracing::error!("ML-KEM public key does not match its masked private key");
                return Err(KspError::KeysetEntryBad);
            }
            Ok(())
        })
    }
}
