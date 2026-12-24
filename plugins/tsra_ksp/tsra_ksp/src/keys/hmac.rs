// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! HMAC keys (SHA-256, SHA-384, SHA-512).
//!
//! Callers compute and check MACs with `NCryptSignHash` and
//! `NCryptVerifySignature`; the message is passed as the "hash" input and
//! the MAC is the signature. Both run in the HSM.

use tsra_api::*;

use crate::algorithms::HmacHash;
use crate::error::KspError;
use crate::error::KspResult;

pub struct HmacMaterial {
    pub key: HsmHmacKey,
    pub hash: HmacHash,
}

/// Longest message the HSM MACs in one command (MBOR and TBOR alike).
pub const MAX_MESSAGE_LEN: usize = 1024;

fn check_message(data: &[u8]) -> KspResult<()> {
    if data.len() > MAX_MESSAGE_LEN {
        return Err(KspError::BadLength);
    }
    Ok(())
}

fn kind(hash: HmacHash) -> HsmKeyKind {
    match hash {
        HmacHash::Sha256 => HsmKeyKind::HmacSha256,
        HmacHash::Sha384 => HsmKeyKind::HmacSha384,
        HmacHash::Sha512 => HsmKeyKind::HmacSha512,
    }
}

fn hash_of(kind: HsmKeyKind) -> KspResult<HmacHash> {
    match kind {
        HsmKeyKind::HmacSha256 => Ok(HmacHash::Sha256),
        HsmKeyKind::HmacSha384 => Ok(HmacHash::Sha384),
        HsmKeyKind::HmacSha512 => Ok(HmacHash::Sha512),
        _ => Err(KspError::BadKey),
    }
}

impl HmacMaterial {
    /// Key length in bits for `hash` (the HSM ties it to the digest size).
    pub fn bits(hash: HmacHash) -> u32 {
        (hash.tag_len() * 8) as u32
    }

    pub fn generate(session: &HsmSession, hash: HmacHash, label: &[u8]) -> KspResult<Self> {
        let mut builder = HsmKeyPropsBuilder::default()
            .class(HsmKeyClass::Secret)
            .key_kind(kind(hash))
            .bits(Self::bits(hash))
            .can_sign(true)
            .can_verify(true)
            .is_session(false);
        if !label.is_empty() {
            builder = builder.label(label);
        }
        let key = HsmKeyManager::generate_key(
            session,
            &mut HsmHmacKeyGenAlgo::default(),
            builder.build()?,
        )?;
        Ok(Self { key, hash })
    }

    pub fn unmask(session: &HsmSession, masked: &[u8]) -> KspResult<Self> {
        let key: HsmHmacKey =
            HsmKeyManager::unmask_key(session, &mut HsmHmacKeyUnmaskAlgo::default(), masked)?;
        let hash = hash_of(key.kind())?;
        Ok(Self { key, hash })
    }

    pub fn from_key(key: HsmHmacKey) -> KspResult<Self> {
        let hash = hash_of(key.kind())?;
        Ok(Self { key, hash })
    }

    pub fn masked(&self) -> KspResult<Vec<u8>> {
        Ok(self.key.masked_key_vec()?)
    }

    pub fn label(&self) -> Vec<u8> {
        self.key.label()
    }

    pub fn sign(&self, data: &[u8], out: &mut [u8]) -> KspResult<usize> {
        check_message(data)?;
        Ok(HsmSigner::sign(
            &mut HsmHmacAlgo::new(),
            &self.key,
            data,
            Some(out),
        )?)
    }

    pub fn verify(&self, data: &[u8], mac: &[u8]) -> KspResult<bool> {
        check_message(data)?;
        if mac.len() != self.hash.tag_len() {
            return Ok(false);
        }
        match HsmVerifier::verify(&mut HsmHmacAlgo::new(), &self.key, data, mac) {
            Ok(valid) => Ok(valid),
            Err(HsmError::InvalidSignature) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
}
