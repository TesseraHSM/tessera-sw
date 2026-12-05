// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RSA keys (2048 to 4096 bits).
//!
//! The HSM cannot generate RSA keys, so private keys enter only by import:
//! the key is wrapped (RSA-OAEP + AES key wrap) to the partition unwrapping
//! key and unwrapped inside the HSM. Signing and decryption run in the HSM;
//! verification and encryption use only the public key and run on the host
//! through CNG.

use tsra_api::*;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;

use crate::algorithms::HashAlg;
use crate::algorithms::MAX_RSA_BITS;
use crate::algorithms::MIN_RSA_BITS;
use crate::cng::ALLOW_DECRYPT_FLAG;
use crate::cng::ALLOW_SIGNING_FLAG;
use crate::cng::RSA_PUBLIC_MAGIC;
use crate::error::KspError;
use crate::error::KspResult;

/// Signature padding for an RSA key.
#[derive(Clone, Copy, Debug)]
pub enum RsaSignPadding {
    Pkcs1(HashAlg),
    Pss(HashAlg, usize),
}

impl RsaSignPadding {
    /// The hash whose digest is signed.
    pub fn hash(self) -> HashAlg {
        match self {
            RsaSignPadding::Pkcs1(hash) | RsaSignPadding::Pss(hash, _) => hash,
        }
    }
}

/// Encryption padding for an RSA key.
#[derive(Clone, Debug)]
pub enum RsaEncPadding {
    Oaep(HashAlg, Vec<u8>),
    Pkcs1,
}

/// An RSA key: the HSM private key (absent for public-only keys) and its
/// public key.
pub struct RsaMaterial {
    pub private: Option<HsmRsaPrivateKey>,
    /// SubjectPublicKeyInfo DER.
    pub public_der: Vec<u8>,
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
    pub bits: u32,
}

fn crypto_hash(hash: HashAlg) -> tsra_crypto::HashAlgo {
    match hash {
        HashAlg::Sha1 => tsra_crypto::HashAlgo::sha1(),
        HashAlg::Sha256 => tsra_crypto::HashAlgo::sha256(),
        HashAlg::Sha384 => tsra_crypto::HashAlgo::sha384(),
        HashAlg::Sha512 => tsra_crypto::HashAlgo::sha512(),
    }
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// Device props for an imported RSA key pair.
///
/// The HSM keeps RSA private keys single-purpose: exactly one of signing or
/// decryption. Private keys use the CRT form, which makes private-key
/// operations several times faster than the plain form.
pub fn key_pair_props(
    bits: u32,
    sign: bool,
    decrypt: bool,
    label: &[u8],
) -> KspResult<(HsmKeyProps, HsmKeyProps)> {
    if sign == decrypt {
        return Err(KspError::InvalidParameter);
    }
    let private = HsmKeyPropsBuilder::default()
        .class(HsmKeyClass::Private)
        .key_kind(HsmKeyKind::RsaCrt)
        .bits(bits)
        .label(label)
        .can_sign(sign)
        .can_decrypt(decrypt)
        .is_session(false);
    let public = HsmKeyPropsBuilder::default()
        .class(HsmKeyClass::Public)
        .key_kind(HsmKeyKind::Rsa)
        .bits(bits)
        .label(label)
        .can_verify(sign)
        .can_encrypt(decrypt)
        .is_session(false);
    Ok((private.build()?, public.build()?))
}

impl RsaMaterial {
    fn from_public_der(private: Option<HsmRsaPrivateKey>, public_der: Vec<u8>) -> KspResult<Self> {
        let der =
            tsra_crypto::DerRsaPublicKey::from_der(&public_der).map_err(|_| KspError::BadKey)?;
        let modulus = strip_zeros(der.n()).to_vec();
        let exponent = strip_zeros(der.e()).to_vec();
        let bits = (modulus.len() * 8) as u32 - modulus.first().map_or(0, |b| b.leading_zeros());
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
            return Err(KspError::BadKey);
        }
        Ok(Self {
            private,
            public_der,
            modulus,
            exponent,
            bits,
        })
    }

    /// Wraps the key material from an unwrapped HSM private key.
    pub fn from_private(private: HsmRsaPrivateKey) -> KspResult<Self> {
        let der = private.pub_key_der_vec()?;
        Self::from_public_der(Some(private), der)
    }

    /// Rebuilds a key from its masked blob.
    pub fn unmask(session: &HsmSession, masked: &[u8]) -> KspResult<Self> {
        let (private, _public): (HsmRsaPrivateKey, HsmRsaPublicKey) =
            HsmKeyManager::unmask_key_pair(session, &mut HsmRsaKeyUnmaskAlgo::default(), masked)?;
        Self::from_private(private)
    }

    /// A public-only key from a `BCRYPT_RSAPUBLIC_BLOB`.
    pub fn from_public_blob(blob: &[u8]) -> KspResult<Self> {
        let word = |i: usize| -> KspResult<u32> {
            let b = blob.get(i * 4..i * 4 + 4).ok_or(KspError::BadData)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        if word(0)? != RSA_PUBLIC_MAGIC {
            return Err(KspError::BadType);
        }
        let (e_len, n_len) = (word(2)? as usize, word(3)? as usize);
        const HEADER: usize = 24;
        if blob.len() != HEADER + e_len + n_len || e_len == 0 || n_len == 0 {
            return Err(KspError::BadData);
        }
        let e = &blob[HEADER..HEADER + e_len];
        let n = &blob[HEADER + e_len..];
        let len = tsra_crypto::DerRsaPublicKey::new(n, e)
            .to_der(None)
            .map_err(|_| KspError::BadKey)?;
        let mut der = vec![0u8; len];
        tsra_crypto::DerRsaPublicKey::new(n, e)
            .to_der(Some(&mut der))
            .map_err(|_| KspError::BadKey)?;
        // Ensure CNG accepts the key before keeping it.
        tsra_crypto::RsaPublicKey::from_bytes(&der).map_err(|_| KspError::BadKey)?;
        Self::from_public_der(None, der)
    }

    /// `BCRYPT_RSAPUBLIC_BLOB` of the public key.
    pub fn public_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.exponent.len() + self.modulus.len());
        for v in [
            RSA_PUBLIC_MAGIC,
            self.bits,
            self.exponent.len() as u32,
            self.modulus.len() as u32,
            0,
            0,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.exponent);
        out.extend_from_slice(&self.modulus);
        out
    }

    /// Modulus length in bytes (signature and ciphertext length).
    pub fn size(&self) -> usize {
        (self.bits as usize).div_ceil(8)
    }

    pub fn private(&self) -> KspResult<&HsmRsaPrivateKey> {
        self.private.as_ref().ok_or(KspError::NotSupported)
    }

    /// The CNG usages the device key permits.
    pub fn natural_usage(&self) -> u32 {
        match &self.private {
            Some(key) if key.can_sign() => ALLOW_SIGNING_FLAG,
            Some(key) if key.can_decrypt() => ALLOW_DECRYPT_FLAG,
            Some(_) => 0,
            // Public keys verify and encrypt.
            None => ALLOW_SIGNING_FLAG | ALLOW_DECRYPT_FLAG,
        }
    }

    pub fn masked(&self) -> KspResult<Vec<u8>> {
        Ok(self.private()?.masked_key_vec()?)
    }

    pub fn label(&self) -> Vec<u8> {
        self.private.as_ref().map(|k| k.label()).unwrap_or_default()
    }

    /// Checks a PSS salt fits the encoded message (RFC 8017, 9.1.1).
    fn check_padding(&self, padding: RsaSignPadding) -> KspResult<()> {
        if let RsaSignPadding::Pss(hash, salt) = padding {
            let room = self.size().saturating_sub(hash.digest_len() + 2);
            if salt > room {
                return Err(KspError::InvalidParameter);
            }
        }
        Ok(())
    }

    pub fn sign(&self, padding: RsaSignPadding, digest: &[u8], out: &mut [u8]) -> KspResult<usize> {
        let key = self.private()?;
        if !key.can_sign() {
            return Err(KspError::Permission);
        }
        self.check_padding(padding)?;
        let mut algo = match padding {
            RsaSignPadding::Pkcs1(hash) => HsmRsaSignAlgo::with_pkcs1_padding(hash.to_hsm()),
            RsaSignPadding::Pss(hash, salt) => {
                HsmRsaSignAlgo::with_pss_padding(hash.to_hsm(), salt)
            }
        };
        Ok(HsmSigner::sign(&mut algo, key, digest, Some(out))?)
    }

    pub fn verify(
        &self,
        padding: RsaSignPadding,
        digest: &[u8],
        signature: &[u8],
    ) -> KspResult<bool> {
        self.check_padding(padding)?;
        if signature.len() != self.size() {
            return Ok(false);
        }
        let key = tsra_crypto::RsaPublicKey::from_bytes(&self.public_der)
            .map_err(|_| KspError::BadKey)?;
        let mut algo = match padding {
            RsaSignPadding::Pkcs1(hash) => {
                tsra_crypto::RsaSignAlgo::with_pkcs1_padding(crypto_hash(hash))
            }
            RsaSignPadding::Pss(hash, salt) => {
                tsra_crypto::RsaSignAlgo::with_pss_padding(crypto_hash(hash), salt)
            }
        };
        Ok(tsra_crypto::Verifier::verify(&mut algo, &key, digest, signature).unwrap_or(false))
    }

    pub fn decrypt(
        &self,
        padding: &RsaEncPadding,
        input: &[u8],
        out: &mut [u8],
    ) -> KspResult<usize> {
        let key = self.private()?;
        if !key.can_decrypt() {
            return Err(KspError::Permission);
        }
        if input.len() != self.size() {
            return Err(KspError::BadLength);
        }
        let mut algo = match padding {
            RsaEncPadding::Oaep(hash, label) => HsmRsaEncryptAlgo::with_oaep_padding(
                hash.to_hsm(),
                (!label.is_empty()).then_some(label.as_slice()),
            ),
            RsaEncPadding::Pkcs1 => HsmRsaEncryptAlgo::with_pkcs1_padding(),
        };
        let needed = HsmDecrypter::decrypt(&mut algo, key, input, None)?;
        let mut plain = zeroize::Zeroizing::new(vec![0u8; needed]);
        let n = HsmDecrypter::decrypt(&mut algo, key, input, Some(&mut plain))?;
        let target = out.get_mut(..n).ok_or(KspError::BufferTooSmall)?;
        target.copy_from_slice(&plain[..n]);
        Ok(n)
    }

    pub fn encrypt(
        &self,
        padding: &RsaEncPadding,
        input: &[u8],
        out: &mut [u8],
    ) -> KspResult<usize> {
        let key = tsra_crypto::RsaPublicKey::from_bytes(&self.public_der)
            .map_err(|_| KspError::BadKey)?;
        let mut algo = match padding {
            RsaEncPadding::Oaep(hash, label) => tsra_crypto::RsaEncryptAlgo::with_oaep_padding(
                crypto_hash(*hash),
                (!label.is_empty()).then_some(label.as_slice()),
            ),
            RsaEncPadding::Pkcs1 => tsra_crypto::RsaEncryptAlgo::with_pkcs1_padding(),
        };
        tsra_crypto::Encrypter::encrypt(&mut algo, &key, input, Some(out))
            .map_err(|_| KspError::BadData)
    }
}

/// Converts an `RSAFULLPRIVATEBLOB` to the equivalent `RSAPRIVATEBLOB`.
///
/// The full blob is the private blob (header, exponent, modulus, primes)
/// followed by the CRT exponents, coefficient and private exponent, all of
/// which follow from the primes and the public exponent.
fn full_to_private(blob: &[u8]) -> KspResult<zeroize::Zeroizing<Vec<u8>>> {
    const HEADER: usize = 24;
    let word = |i: usize| -> KspResult<usize> {
        let b = blob.get(i * 4..i * 4 + 4).ok_or(KspError::BadData)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    if word(0)? as u32 != crate::cng::RSA_FULL_PRIVATE_MAGIC {
        return Err(KspError::BadType);
    }
    let (e, n, p, q) = (word(2)?, word(3)?, word(4)?, word(5)?);
    let private_len = HEADER + e + n + p + q;
    if blob.len() != private_len + p + q + p + n {
        return Err(KspError::BadData);
    }
    let mut private = zeroize::Zeroizing::new(blob[..private_len].to_vec());
    private[..4].copy_from_slice(&crate::cng::RSA_PRIVATE_MAGIC.to_le_bytes());
    Ok(private)
}

/// Converts an RSA private key blob (BCrypt or PKCS#8) to PKCS#8 DER.
pub fn private_der(blob_type: &str, blob: &[u8]) -> KspResult<zeroize::Zeroizing<Vec<u8>>> {
    let key = match blob_type {
        crate::cng::BLOB_RSA_PRIVATE => {
            tsra_crypto::RsaPrivateKey::from_bcrypt_blob(blob).map_err(|_| KspError::BadData)?
        }
        crate::cng::BLOB_RSA_FULL_PRIVATE => {
            tsra_crypto::RsaPrivateKey::from_bcrypt_blob(&full_to_private(blob)?)
                .map_err(|_| KspError::BadData)?
        }
        _ => tsra_crypto::RsaPrivateKey::from_bytes(blob).map_err(|_| KspError::BadData)?,
    };
    let len = key.to_bytes(None).map_err(|_| KspError::BadData)?;
    let mut der = zeroize::Zeroizing::new(vec![0u8; len]);
    key.to_bytes(Some(&mut der))
        .map_err(|_| KspError::BadData)?;
    Ok(der)
}
