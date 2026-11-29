// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ML-DSA (FIPS 204) keys.
//!
//! The HSM keeps no ML-DSA keys: the private key is HSM-masked and stored
//! with its public key, which the device cannot recompute from the masked
//! blob. A key opened or imported with a claimed public key therefore passes
//! a pairwise consistency test first (an HSM signature that the public key
//! verifies), so a substituted public key is refused.
//!
//! The HSM signs the 64-byte message representative `μ`, which the provider
//! takes as given (external `μ`) or computes in the HSM: from the message
//! and context string (pure ML-DSA) or from a digest (HashML-DSA). A pure
//! message whose `M'` is longer than the HSM's hash takes
//! ([`HSM_MLDSA_DEVICE_MU_MAX_LEN`]) is hashed on the host instead, through
//! CNG's SHAKE256 (Windows 11 24H2 and Windows Server 2025 or later).
//! Verification runs on the host through CNG, or on the HSM where CNG lacks
//! ML-DSA.

use std::cell::Cell;

use tsra_api::*;
use tsra_crypto::Hasher;
use tsra_crypto::ImportableKey;

use super::pairwise;
use crate::algorithms::HashAlg;
use crate::algorithms::MlDsaSet;
use crate::error::KspError;
use crate::error::KspResult;

/// Length of the message representative `μ`.
pub const MU_LEN: usize = HSM_MLDSA_MU_LEN;

/// What a signature covers.
#[derive(Clone, Copy, Debug)]
pub enum MlDsaInput<'a> {
    /// Pure ML-DSA over `message` under `context`.
    Pure {
        context: &'a [u8],
        message: &'a [u8],
    },
    /// HashML-DSA over a `hash` digest under `context`.
    PreHash {
        context: &'a [u8],
        hash: HashAlg,
        digest: &'a [u8],
    },
    /// An external `μ`.
    Mu(&'a [u8]),
}

/// An ML-DSA key: the HSM-masked private key (absent for public-only keys)
/// and the FIPS 204 encoded public key.
pub struct MlDsaMaterial {
    pub set: MlDsaSet,
    pub masked: Option<Vec<u8>>,
    pub public: Vec<u8>,
}

fn params(set: MlDsaSet) -> HsmMlDsaParams {
    match set {
        MlDsaSet::MlDsa44 => HsmMlDsaParams::MlDsa44,
        MlDsaSet::MlDsa65 => HsmMlDsaParams::MlDsa65,
        MlDsaSet::MlDsa87 => HsmMlDsaParams::MlDsa87,
    }
}

fn set_of(params: HsmMlDsaParams) -> MlDsaSet {
    match params {
        HsmMlDsaParams::MlDsa44 => MlDsaSet::MlDsa44,
        HsmMlDsaParams::MlDsa65 => MlDsaSet::MlDsa65,
        HsmMlDsaParams::MlDsa87 => MlDsaSet::MlDsa87,
    }
}

fn host_public(public: &[u8]) -> KspResult<tsra_crypto::MlDsaPublicKey> {
    tsra_crypto::MlDsaPublicKey::from_bytes(public).map_err(|_| KspError::BadKey)
}

thread_local! {
    /// `μ` computations on this thread: (in the HSM, on the host).
    static MU_COUNTS: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

/// `μ` computations on the calling thread: (in the HSM, on the host).
pub fn mu_counts() -> (u64, u64) {
    MU_COUNTS.with(Cell::get)
}

fn count_mu(in_hsm: bool) {
    MU_COUNTS.with(|counts| {
        let (hsm, host) = counts.get();
        counts.set(if in_hsm {
            (hsm.saturating_add(1), host)
        } else {
            (hsm, host.saturating_add(1))
        });
    });
}

/// A `μ` the HSM computed.
fn hsm_mu(mu: Vec<u8>) -> KspResult<[u8; MU_LEN]> {
    let mu = mu.try_into().map_err(|_| KspError::Internal)?;
    count_mu(true);
    Ok(mu)
}

/// The HSM's HashML-DSA pre-hash function for `hash`.
fn pre_hash(hash: HashAlg) -> KspResult<HsmMlDsaPreHash> {
    Ok(match hash {
        HashAlg::Sha256 => HsmMlDsaPreHash::Sha256,
        HashAlg::Sha384 => HsmMlDsaPreHash::Sha384,
        HashAlg::Sha512 => HsmMlDsaPreHash::Sha512,
        // SHA-1 is not an approved HashML-DSA pre-hash.
        HashAlg::Sha1 => return Err(KspError::NotSupported),
    })
}

impl MlDsaMaterial {
    /// Generates a key pair in the HSM, masked under the partition-local
    /// masking key so it outlives the session.
    pub fn generate(session: &HsmSession, set: MlDsaSet) -> KspResult<Self> {
        let pair = HsmMlDsaAlgo::generate_masked(session, params(set), HsmKeyScope::Local)?;
        Ok(Self {
            set,
            masked: Some(pair.masked_key),
            public: pair.public_key,
        })
    }

    /// A key from its masked private key and claimed public key, after the
    /// pairwise consistency test.
    pub fn from_masked(session: &HsmSession, masked: &[u8], public: &[u8]) -> KspResult<Self> {
        let (_, params) =
            HsmMlDsaAlgo::masked_key_info(masked).map_err(|_| KspError::KeysetEntryBad)?;
        let set = set_of(params);
        if public.len() != set.public_key_len() {
            return Err(KspError::KeysetEntryBad);
        }
        let key = Self {
            set,
            masked: Some(masked.to_vec()),
            public: public.to_vec(),
        };
        key.check_pair(session)?;
        Ok(key)
    }

    /// A public-only key from an encoded public key. Every string of a
    /// parameter set's public-key length encodes a valid key.
    pub fn from_public(public: &[u8]) -> KspResult<Self> {
        let set = MlDsaSet::from_public_key_len(public.len()).ok_or(KspError::BadKey)?;
        Ok(Self {
            set,
            masked: None,
            public: public.to_vec(),
        })
    }

    pub fn masked(&self) -> KspResult<Vec<u8>> {
        self.masked.clone().ok_or(KspError::NotSupported)
    }

    /// Refuses a public key the masked private key does not match: the HSM
    /// signs a random `μ` that the public key must verify.
    fn check_pair(&self, session: &HsmSession) -> KspResult<()> {
        let masked = self.masked.as_deref().ok_or(KspError::Internal)?;
        pairwise::check(masked, &self.public, || {
            let mut mu = [0u8; MU_LEN];
            tsra_crypto::Rng::rand_bytes(&mut mu)?;
            let mut signature = vec![0u8; self.set.signature_len()];
            self.sign(session, &mu, &mut signature)?;
            if !self.verify(session, &mu, &signature)? {
                tracing::error!("ML-DSA public key does not match its masked private key");
                return Err(KspError::KeysetEntryBad);
            }
            Ok(())
        })
    }

    /// The message representative `μ` a signature over `input` covers,
    /// computed in the HSM unless a pure message is too long for its hash.
    pub fn mu(&self, session: &HsmSession, input: MlDsaInput<'_>) -> KspResult<[u8; MU_LEN]> {
        match input {
            MlDsaInput::Mu(given) => given.try_into().map_err(|_| KspError::InvalidParameter),
            MlDsaInput::Pure { context, message } => {
                if context.len() > HSM_MLDSA_CONTEXT_MAX_LEN {
                    return Err(KspError::InvalidParameter);
                }
                // M' = 0 || len(ctx) || ctx || M (FIPS 204, Algorithm 2).
                if message.len() <= HSM_MLDSA_DEVICE_MU_MAX_LEN - 2 - context.len() {
                    return hsm_mu(HsmMlDsaAlgo::mu(session, &self.public, context, message)?);
                }
                let key = host_public(&self.public)?;
                let mut algo = tsra_crypto::HashAlgo::mldsa_mu(&key, context)?;
                let mut mu = [0u8; MU_LEN];
                Hasher::hash(&mut algo, message, Some(&mut mu))?;
                count_mu(false);
                Ok(mu)
            }
            MlDsaInput::PreHash {
                context,
                hash,
                digest,
            } => {
                if context.len() > HSM_MLDSA_CONTEXT_MAX_LEN || digest.len() != hash.digest_len() {
                    return Err(KspError::InvalidParameter);
                }
                hsm_mu(HsmMlDsaAlgo::prehash_mu(
                    session,
                    &self.public,
                    context,
                    pre_hash(hash)?,
                    digest,
                )?)
            }
        }
    }

    /// Signs `mu` in the HSM; returns the signature length.
    pub fn sign(
        &self,
        session: &HsmSession,
        mu: &[u8; MU_LEN],
        out: &mut [u8],
    ) -> KspResult<usize> {
        let masked = self.masked.as_deref().ok_or(KspError::NotSupported)?;
        Ok(HsmMlDsaAlgo::sign_masked(
            session,
            masked,
            mu,
            HsmMlDsaHedge::Preferred,
            Some(out),
        )?)
    }

    /// Verifies `signature` over `mu`: on the host, or in the HSM where CNG
    /// lacks ML-DSA (before Windows 11 24H2 and Windows Server 2025).
    pub fn verify(
        &self,
        session: &HsmSession,
        mu: &[u8; MU_LEN],
        signature: &[u8],
    ) -> KspResult<bool> {
        if signature.len() != self.set.signature_len() {
            return Ok(false);
        }
        let host = host_public(&self.public).and_then(|key| {
            Ok(tsra_crypto::Verifier::verify(
                &mut tsra_crypto::MlDsaAlgo::external_mu(),
                &key,
                mu,
                signature,
            )?)
        });
        match host {
            Ok(valid) => Ok(valid),
            Err(_) => Ok(HsmMlDsaAlgo::verify(session, &self.public, mu, signature)?),
        }
    }
}
