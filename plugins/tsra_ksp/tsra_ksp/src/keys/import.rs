// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Import of key material into the HSM.
//!
//! Every key enters the HSM wrapped with `CKM_RSA_AES_KEY_WRAP` (RSA-OAEP of
//! an ephemeral AES key, then AES key wrap with padding) to the partition
//! unwrapping key, and is unwrapped inside the HSM. Plaintext blobs are
//! converted to PKCS#8 (asymmetric) or raw bytes (symmetric) in zeroizing
//! buffers and wrapped on the host. Callers that never want plaintext on the
//! host wrap the key themselves to `TSRA_BUILTIN_UNWRAP_KEY` and import a
//! `PKCS11RsaAesWrapBlob`.

use tsra_api::*;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;
use zeroize::Zeroizing;

use super::Material;
use super::aes::AesKey;
use super::aes::AesMaterial;
use super::ecc::EccMaterial;
use super::ecc::EccRole;
use super::hmac::HmacMaterial;
use super::props::decode_str;
use super::rsa::RsaMaterial;
use super::rsa::key_pair_props;
use crate::algorithms::Algorithm;
use crate::algorithms::Curve;
use crate::algorithms::HashAlg;
use crate::algorithms::HmacHash;
use crate::algorithms::SessionMode;
use crate::cng::*;
use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;

/// OAEP hash of host-side wraps.
const WRAP_HASH: HashAlg = HashAlg::Sha256;
/// Size in bytes of the ephemeral AES key-encryption key.
const WRAP_KEK_LEN: usize = 32;
/// RSA-OAEP block length under the 2048-bit unwrapping key.
const OAEP_BLOCK_LEN: usize = 256;
/// Bytes AES key wrap with padding adds to its (8-byte padded) input.
const KWP_OVERHEAD: usize = 8;
/// RSA modulus sizes the HSM holds.
const RSA_SIZES: [u32; 3] = [2048, 3072, 4096];
/// Smallest HMAC key accepted under the FIPS policy (112-bit strength).
const FIPS_MIN_HMAC_KEY_LEN: usize = 14;

/// Key material awaiting import.
pub enum PlainKey {
    /// PKCS#8 DER.
    Rsa { der: Zeroizing<Vec<u8>>, bits: u32 },
    /// PKCS#8 DER.
    Ecc {
        algorithm: Algorithm,
        curve: Curve,
        der: Zeroizing<Vec<u8>>,
    },
    /// Raw key bytes for AES, XTS-AES or HMAC.
    Symmetric {
        algorithm: Algorithm,
        bytes: Zeroizing<Vec<u8>>,
    },
    /// Wrapped to the unwrapping key by the caller; the key size is resolved
    /// when the key is finalized.
    Wrapped {
        algorithm: Algorithm,
        hash: HashAlg,
        wrapped: Vec<u8>,
    },
}

impl PlainKey {
    pub fn algorithm(&self) -> Algorithm {
        match self {
            PlainKey::Rsa { .. } => Algorithm::Rsa,
            PlainKey::Ecc { algorithm, .. }
            | PlainKey::Symmetric { algorithm, .. }
            | PlainKey::Wrapped { algorithm, .. } => *algorithm,
        }
    }

    /// Key size in bits, when known before the import.
    pub fn bits(&self) -> Option<u32> {
        match self {
            PlainKey::Rsa { bits, .. } => Some(*bits),
            PlainKey::Ecc { curve, .. } => Some(curve.bits()),
            PlainKey::Symmetric { bytes, .. } => Some((bytes.len() * 8) as u32),
            PlainKey::Wrapped { algorithm, .. } => algorithm.fixed_curve().map(Curve::bits),
        }
    }
}

impl std::fmt::Debug for PlainKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PlainKey({:?}, <redacted>)", self.algorithm())
    }
}

fn word(data: &[u8], index: usize) -> KspResult<u32> {
    let b = data
        .get(index * 4..index * 4 + 4)
        .ok_or(KspError::BadData)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn crypto_curve(curve: Curve) -> tsra_crypto::EccCurve {
    match curve {
        Curve::P256 => tsra_crypto::EccCurve::P256,
        Curve::P384 => tsra_crypto::EccCurve::P384,
        Curve::P521 => tsra_crypto::EccCurve::P521,
    }
}

fn crypto_hash(hash: HashAlg) -> tsra_crypto::HashAlgo {
    match hash {
        HashAlg::Sha1 => tsra_crypto::HashAlgo::sha1(),
        HashAlg::Sha256 => tsra_crypto::HashAlgo::sha256(),
        HashAlg::Sha384 => tsra_crypto::HashAlgo::sha384(),
        HashAlg::Sha512 => tsra_crypto::HashAlgo::sha512(),
    }
}

fn ecc_der(key: &tsra_crypto::EccPrivateKey) -> KspResult<Zeroizing<Vec<u8>>> {
    let len = key.to_bytes(None).map_err(|_| KspError::BadData)?;
    let mut der = Zeroizing::new(vec![0u8; len]);
    key.to_bytes(Some(&mut der))
        .map_err(|_| KspError::BadData)?;
    Ok(der)
}

fn rsa_key(der: Zeroizing<Vec<u8>>) -> KspResult<PlainKey> {
    let key = tsra_crypto::RsaPrivateKey::from_bytes(&der).map_err(|_| KspError::BadData)?;
    let bits = (tsra_crypto::Key::size(&key) * 8) as u32;
    if !RSA_SIZES.contains(&bits) {
        return Err(KspError::NotSupported);
    }
    Ok(PlainKey::Rsa { der, bits })
}

/// The ECC algorithm for a key whose role the blob does not say: ECDSA
/// unless the caller asked for ECDH.
fn ecc_algorithm(hint: Option<Algorithm>, curve: Curve) -> Algorithm {
    match hint {
        Some(Algorithm::Ecdh(c)) if c.is_none_or(|c| c == curve) => Algorithm::Ecdh(c),
        Some(Algorithm::Ecdsa(None)) => Algorithm::Ecdsa(None),
        _ => Algorithm::Ecdsa(Some(curve)),
    }
}

/// Block length of the HMAC hash, in bytes.
fn hmac_block_len(hash: HmacHash) -> usize {
    match hash {
        HmacHash::Sha256 => 64,
        HmacHash::Sha384 | HmacHash::Sha512 => 128,
    }
}

/// Converts an HMAC key to the digest-sized key the HSM holds without
/// changing any MAC: HMAC zero-pads keys shorter than the block and hashes
/// keys longer than it, so a short key equals itself zero-padded and a long
/// key equals its digest.
fn hmac_key(hash: HmacHash, key: &[u8], fips: bool) -> KspResult<Zeroizing<Vec<u8>>> {
    let size = HmacMaterial::bits(hash) as usize / 8;
    if key.is_empty() || (fips && key.len() < FIPS_MIN_HMAC_KEY_LEN) {
        return Err(KspError::InvalidParameter);
    }
    let mut out = Zeroizing::new(vec![0u8; size]);
    if key.len() <= size {
        out[..key.len()].copy_from_slice(key);
    } else if key.len() > hmac_block_len(hash) {
        tsra_crypto::Hasher::hash(&mut crypto_hash(hash.hash()), key, Some(&mut out))
            .map_err(|_| KspError::Internal)?;
    } else {
        // Longer than the digest but within the block: no equivalent key
        // of the size the HSM holds exists.
        return Err(KspError::NotSupported);
    }
    Ok(out)
}

/// Parses a plaintext private or secret key blob. `hint` is the algorithm
/// the caller named, if any.
pub fn parse(
    blob_type: &str,
    data: &[u8],
    hint: Option<Algorithm>,
    fips: bool,
) -> KspResult<PlainKey> {
    match blob_type {
        BLOB_RSA_PRIVATE | BLOB_RSA_FULL_PRIVATE => {
            rsa_key(super::rsa::private_der(blob_type, data)?)
        }
        BLOB_PKCS8_PRIVATE => {
            if let Ok(der) = super::rsa::private_der(blob_type, data) {
                return rsa_key(der);
            }
            let key =
                tsra_crypto::EccPrivateKey::from_bytes(data).map_err(|_| KspError::BadData)?;
            let bits = tsra_crypto::EccKeyOp::curve(&key).bit_size() as u32;
            let curve = Curve::from_bits(bits).ok_or(KspError::NotSupported)?;
            Ok(PlainKey::Ecc {
                algorithm: ecc_algorithm(hint, curve),
                curve,
                der: ecc_der(&key)?,
            })
        }
        BLOB_ECC_PRIVATE => {
            let (ecdsa, curve) = match word(data, 0)? {
                ECDSA_P256_PRIVATE_MAGIC => (true, Curve::P256),
                ECDSA_P384_PRIVATE_MAGIC => (true, Curve::P384),
                ECDSA_P521_PRIVATE_MAGIC => (true, Curve::P521),
                ECDH_P256_PRIVATE_MAGIC => (false, Curve::P256),
                ECDH_P384_PRIVATE_MAGIC => (false, Curve::P384),
                ECDH_P521_PRIVATE_MAGIC => (false, Curve::P521),
                _ => return Err(KspError::BadType),
            };
            let coord = word(data, 1)? as usize;
            if coord != curve.coordinate_len() || data.len() != 8 + 3 * coord {
                return Err(KspError::BadData);
            }
            let key = tsra_crypto::EccPrivateKey::from_scalar(
                crypto_curve(curve),
                &data[8 + 2 * coord..],
            )
            .map_err(|_| KspError::BadData)?;
            // The blob's public point must be the scalar's.
            let der = ecc_der(&key)?;
            let public =
                tsra_crypto::PrivateKey::public_key(&key).map_err(|_| KspError::BadData)?;
            let public_der = public.to_vec().map_err(|_| KspError::BadData)?;
            let (x, y) = super::ecc::coordinates(curve, &public_der)?;
            if x != data[8..8 + coord] || y != data[8 + coord..8 + 2 * coord] {
                return Err(KspError::BadData);
            }
            Ok(PlainKey::Ecc {
                algorithm: if ecdsa {
                    Algorithm::Ecdsa(Some(curve))
                } else {
                    Algorithm::Ecdh(Some(curve))
                },
                curve,
                der,
            })
        }
        BLOB_CIPHER_KEY => {
            // NCRYPT_KEY_BLOB_HEADER: cbSize, dwMagic, cbAlgName, cbKeyData.
            const HEADER: usize = 16;
            if word(data, 0)? as usize != HEADER || word(data, 1)? != CIPHER_KEY_BLOB_MAGIC {
                return Err(KspError::BadData);
            }
            let name_len = word(data, 2)? as usize;
            let key_len = word(data, 3)? as usize;
            if HEADER
                .checked_add(name_len)
                .and_then(|n| n.checked_add(key_len))
                != Some(data.len())
            {
                return Err(KspError::BadData);
            }
            let name = decode_str(&data[HEADER..HEADER + name_len])?;
            let algorithm = Algorithm::parse(&name).ok_or(KspError::BadAlgorithm)?;
            let key = &data[HEADER + name_len..];
            let bytes = match algorithm {
                Algorithm::Aes if [16, 24, 32].contains(&key.len()) => Zeroizing::new(key.to_vec()),
                Algorithm::XtsAes if key.len() * 8 == super::aes::XTS_KEY_BITS as usize => {
                    // IEEE 1619 requires distinct data and tweak keys.
                    let (data_key, tweak_key) = key.split_at(key.len() / 2);
                    if data_key == tweak_key {
                        return Err(KspError::BadKey);
                    }
                    Zeroizing::new(key.to_vec())
                }
                Algorithm::Aes | Algorithm::XtsAes => return Err(KspError::InvalidParameter),
                Algorithm::Hmac(hash) => hmac_key(hash, key, fips)?,
                _ => return Err(KspError::BadType),
            };
            Ok(PlainKey::Symmetric { algorithm, bytes })
        }
        _ => Err(KspError::BadType),
    }
}

/// Parses a `PKCS11RsaAesWrapBlob` holding a key of `algorithm`.
pub fn parse_wrapped(algorithm: Algorithm, data: &[u8]) -> KspResult<PlainKey> {
    // BCRYPT_PKCS11_RSA_AES_WRAP_BLOB: dwMagic, cbKey, cbPaddingAlgId,
    // cbPaddingLabel; then the wrapped key, the OAEP hash name and label.
    const HEADER: usize = 16;
    if word(data, 0)? != PKCS11_RSA_AES_WRAP_MAGIC {
        return Err(KspError::BadData);
    }
    let key_len = word(data, 1)? as usize;
    let hash_len = word(data, 2)? as usize;
    let label_len = word(data, 3)? as usize;
    if HEADER
        .checked_add(key_len)
        .and_then(|n| n.checked_add(hash_len))
        .and_then(|n| n.checked_add(label_len))
        != Some(data.len())
        || key_len <= OAEP_BLOCK_LEN
    {
        return Err(KspError::BadData);
    }
    if label_len != 0 {
        // The HSM unwraps without an OAEP label.
        return Err(KspError::NotSupported);
    }
    let hash_name = decode_str(&data[HEADER + key_len..HEADER + key_len + hash_len])?;
    let hash = HashAlg::parse(&hash_name).ok_or(KspError::NotSupported)?;
    if matches!(algorithm, Algorithm::MlDsa | Algorithm::MlKem) {
        return Err(KspError::NotSupported);
    }
    Ok(PlainKey::Wrapped {
        algorithm,
        hash,
        wrapped: data[HEADER..HEADER + key_len].to_vec(),
    })
}

fn wrap(device: &Device, plaintext: &[u8]) -> KspResult<Vec<u8>> {
    let (_, public) = device.unwrapping_key()?;
    let mut algo = HsmRsaAesWrapAlgo::new(WRAP_HASH.to_hsm(), WRAP_KEK_LEN);
    Ok(HsmEncrypter::encrypt_vec(&mut algo, &public, plaintext)?)
}

/// Wraps an AES-XTS key for the session. TBOR holds it as one key; MBOR
/// holds two AES-256 keys and unwraps `header || wrap(K1) || wrap(K2)`.
fn wrap_xts(device: &Device, key: &[u8]) -> KspResult<Vec<u8>> {
    /// "TSRA-XTS" key-pair blob marker and version.
    const PAIR_MAGIC: u64 = 0x5354_582D_4152_5354;
    const PAIR_VERSION: u16 = 1;
    if device.mode == SessionMode::Ex {
        return wrap(device, key);
    }
    let (k1, k2) = key.split_at(key.len() / 2);
    let (w1, w2) = (wrap(device, k1)?, wrap(device, k2)?);
    let len = |w: &[u8]| u16::try_from(w.len()).map_err(|_| KspError::Internal);
    let mut blob = Vec::with_capacity(16 + w1.len() + w2.len());
    blob.extend_from_slice(&PAIR_MAGIC.to_le_bytes());
    blob.extend_from_slice(&PAIR_VERSION.to_le_bytes());
    blob.extend_from_slice(&len(&w1)?.to_le_bytes());
    blob.extend_from_slice(&len(&w2)?.to_le_bytes());
    blob.extend_from_slice(&[0; 2]);
    blob.extend_from_slice(&w1);
    blob.extend_from_slice(&w2);
    Ok(blob)
}

fn symmetric_props(
    kind: HsmKeyKind,
    bits: u32,
    label: &[u8],
    hmac: bool,
) -> KspResult<HsmKeyProps> {
    let mut builder = HsmKeyPropsBuilder::default()
        .class(HsmKeyClass::Secret)
        .key_kind(kind)
        .bits(bits)
        .is_session(false);
    builder = if hmac {
        builder.can_sign(true).can_verify(true)
    } else {
        builder.can_encrypt(true).can_decrypt(true)
    };
    if !label.is_empty() {
        builder = builder.label(label);
    }
    Ok(builder.build()?)
}

/// What an imported key may do.
#[derive(Clone, Copy, Debug)]
pub struct ImportUsage {
    pub sign: bool,
    pub decrypt: bool,
    /// AES keys: import as an AES-GCM key.
    pub gcm: bool,
}

/// Sizes to try for a caller-wrapped key, most likely first.
///
/// The wrapped length fixes symmetric key sizes exactly. Asymmetric keys
/// are PKCS#8 of slightly varying length, so the nearest typical size is
/// tried first and the device's size check rejects the others.
fn candidate_bits(algorithm: Algorithm, wrapped_len: usize, hint: Option<u32>) -> Vec<u32> {
    if let Some(bits) = hint {
        return vec![bits];
    }
    let payload = wrapped_len.saturating_sub(OAEP_BLOCK_LEN + KWP_OVERHEAD);
    let nearest = |typical: &[(u32, usize)]| -> Vec<u32> {
        let mut sizes = typical.to_vec();
        sizes.sort_by_key(|&(_, len)| len.abs_diff(payload));
        sizes.into_iter().map(|(bits, _)| bits).collect()
    };
    match algorithm {
        // PKCS#8 RSA private keys are about 9/16 of the modulus bits in
        // bytes, plus their encoding.
        Algorithm::Rsa => nearest(&[(2048, 1218), (3072, 1794), (4096, 2376)]),
        Algorithm::Ecdsa(Some(c)) | Algorithm::Ecdh(Some(c)) => vec![c.bits()],
        Algorithm::Ecdsa(None) | Algorithm::Ecdh(None) => {
            nearest(&[(256, 138), (384, 185), (521, 241)])
        }
        // One size only; MBOR blobs wrap the two halves separately.
        Algorithm::XtsAes => vec![super::aes::XTS_KEY_BITS],
        Algorithm::Aes | Algorithm::Hmac(_) => vec![(payload * 8) as u32],
        Algorithm::MlDsa | Algorithm::MlKem | Algorithm::Kdf(_) => Vec::new(),
    }
}

/// Imports `key` into the HSM. `size_hint` is a key size the caller set
/// before finalizing a caller-wrapped key.
pub fn import(
    device: &Device,
    key: &PlainKey,
    usage: ImportUsage,
    size_hint: Option<u32>,
    label: &[u8],
) -> KspResult<Material> {
    match key {
        PlainKey::Rsa { der, bits } => unwrap(
            device,
            Algorithm::Rsa,
            *bits,
            WRAP_HASH,
            &wrap(device, der)?,
            usage,
            label,
        ),
        PlainKey::Ecc {
            algorithm,
            curve,
            der,
        } => unwrap(
            device,
            *algorithm,
            curve.bits(),
            WRAP_HASH,
            &wrap(device, der)?,
            usage,
            label,
        ),
        PlainKey::Symmetric { algorithm, bytes } => unwrap(
            device,
            *algorithm,
            (bytes.len() * 8) as u32,
            WRAP_HASH,
            &if *algorithm == Algorithm::XtsAes {
                wrap_xts(device, bytes)?
            } else {
                wrap(device, bytes)?
            },
            usage,
            label,
        ),
        PlainKey::Wrapped {
            algorithm,
            hash,
            wrapped,
        } => {
            let mut first_error = None;
            for bits in candidate_bits(*algorithm, wrapped.len(), size_hint) {
                match unwrap(device, *algorithm, bits, *hash, wrapped, usage, label) {
                    Ok(material) => return Ok(material),
                    // Other sizes cannot help when the device is unavailable.
                    Err(e @ (KspError::DeviceNotReady | KspError::DeviceNotFound)) => {
                        return Err(e);
                    }
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
            }
            Err(first_error.unwrap_or(KspError::BadData))
        }
    }
}

fn unwrap(
    device: &Device,
    algorithm: Algorithm,
    bits: u32,
    hash: HashAlg,
    wrapped: &[u8],
    usage: ImportUsage,
    label: &[u8],
) -> KspResult<Material> {
    let (unwrapping, _) = device.unwrapping_key()?;
    let hash = hash.to_hsm();
    Ok(match algorithm {
        Algorithm::Rsa => {
            let (private, public) = key_pair_props(bits, usage.sign, usage.decrypt, label)?;
            let (key, _): (HsmRsaPrivateKey, HsmRsaPublicKey) = HsmKeyManager::unwrap_key_pair(
                &mut HsmRsaKeyRsaAesKeyUnwrapAlgo::new(hash),
                &unwrapping,
                wrapped,
                private,
                public,
            )?;
            Material::Rsa(RsaMaterial::from_private(key)?)
        }
        Algorithm::Ecdsa(curve) | Algorithm::Ecdh(curve) => {
            let curve = match curve {
                Some(c) => c,
                None => Curve::from_bits(bits).ok_or(KspError::InvalidParameter)?,
            };
            let role = if matches!(algorithm, Algorithm::Ecdsa(_)) {
                EccRole::Sign
            } else {
                EccRole::Derive
            };
            let (private, public) = super::ecc::props_pair(curve, role, label)?;
            let (key, _): (HsmEccPrivateKey, HsmEccPublicKey) = HsmKeyManager::unwrap_key_pair(
                &mut HsmEccKeyRsaAesKeyUnwrapAlgo::new(hash),
                &unwrapping,
                wrapped,
                private,
                public,
            )?;
            Material::Ecc(EccMaterial::from_private(key)?)
        }
        Algorithm::Aes if usage.gcm => {
            if bits != super::aes::GCM_KEY_BITS {
                return Err(KspError::NotSupported);
            }
            Material::Aes(AesMaterial {
                key: AesKey::Gcm(HsmKeyManager::unwrap_key(
                    &mut HsmAesGcmKeyRsaAesKeyUnwrapAlgo::new(hash),
                    &unwrapping,
                    wrapped,
                    symmetric_props(HsmKeyKind::AesGcm, bits, label, false)?,
                )?),
                bits,
            })
        }
        Algorithm::Aes => Material::Aes(AesMaterial::from_plain(HsmKeyManager::unwrap_key(
            &mut HsmAesKeyRsaAesKeyUnwrapAlgo::new(hash),
            &unwrapping,
            wrapped,
            symmetric_props(HsmKeyKind::Aes, bits, label, false)?,
        )?)),
        Algorithm::XtsAes => Material::Aes(AesMaterial {
            key: AesKey::Xts(HsmKeyManager::unwrap_key(
                &mut HsmAesXtsKeyRsaAesKeyUnwrapAlgo::new(hash),
                &unwrapping,
                wrapped,
                symmetric_props(HsmKeyKind::AesXts, bits, label, false)?,
            )?),
            bits,
        }),
        Algorithm::Hmac(hmac) => {
            let kind = match hmac {
                HmacHash::Sha256 => HsmKeyKind::HmacSha256,
                HmacHash::Sha384 => HsmKeyKind::HmacSha384,
                HmacHash::Sha512 => HsmKeyKind::HmacSha512,
            };
            Material::Hmac(HmacMaterial::from_key(HsmKeyManager::unwrap_key(
                &mut HsmHmacKeyRsaAesKeyUnwrapAlgo::new(hash),
                &unwrapping,
                wrapped,
                symmetric_props(kind, bits, label, true)?,
            )?)?)
        }
        Algorithm::MlDsa | Algorithm::MlKem | Algorithm::Kdf(_) => {
            return Err(KspError::NotSupported);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_keys_normalize_without_changing_the_mac() {
        // Short keys are zero-padded to the digest size.
        let short = hmac_key(HmacHash::Sha256, b"Jefe", false).expect("short key");
        assert_eq!(&short[..4], b"Jefe");
        assert!(short[4..].iter().all(|&b| b == 0));
        assert_eq!(short.len(), 32);
        // Keys longer than the block become their digest.
        let long = hmac_key(HmacHash::Sha256, &[0xAA; 131], false).expect("long key");
        let mut digest = [0u8; 32];
        tsra_crypto::Hasher::hash(
            &mut tsra_crypto::HashAlgo::sha256(),
            &[0xAA; 131],
            Some(&mut digest),
        )
        .expect("hash");
        assert_eq!(&long[..], &digest);
        // Between the digest and the block size there is no equivalent key.
        assert_eq!(
            hmac_key(HmacHash::Sha256, &[1; 40], false).map(|_| ()),
            Err(KspError::NotSupported)
        );
        // The FIPS policy requires 112-bit keys.
        assert_eq!(
            hmac_key(HmacHash::Sha256, b"Jefe", true).map(|_| ()),
            Err(KspError::InvalidParameter)
        );
    }

    #[test]
    fn wrapped_sizes_follow_the_wrapped_length() {
        let len = |payload: usize| OAEP_BLOCK_LEN + payload.div_ceil(8) * 8 + KWP_OVERHEAD;
        assert_eq!(candidate_bits(Algorithm::Aes, len(16), None), vec![128]);
        assert_eq!(candidate_bits(Algorithm::Aes, len(32), None), vec![256]);
        assert_eq!(candidate_bits(Algorithm::XtsAes, len(64), None), vec![512]);
        assert_eq!(candidate_bits(Algorithm::Rsa, len(1792), None)[0], 3072);
        assert_eq!(candidate_bits(Algorithm::Rsa, len(1217), None)[0], 2048);
        assert_eq!(
            candidate_bits(Algorithm::Rsa, len(2375), None),
            vec![4096, 3072, 2048]
        );
        assert_eq!(
            candidate_bits(Algorithm::Rsa, len(1217), Some(4096)),
            vec![4096]
        );
        assert_eq!(
            candidate_bits(Algorithm::Ecdsa(Some(Curve::P384)), 0, None),
            vec![384]
        );
    }

    #[test]
    fn wrapped_blob_layout_is_checked() {
        let hash: Vec<u8> = "SHA256\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let blob = |magic: u32, key: &[u8], label: &[u8]| {
            let mut b = Vec::new();
            for v in [
                magic,
                key.len() as u32,
                hash.len() as u32,
                label.len() as u32,
            ] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            b.extend_from_slice(key);
            b.extend_from_slice(&hash);
            b.extend_from_slice(label);
            b
        };
        let key = vec![7u8; 300];
        match parse_wrapped(Algorithm::Aes, &blob(PKCS11_RSA_AES_WRAP_MAGIC, &key, &[])) {
            Ok(PlainKey::Wrapped { hash, wrapped, .. }) => {
                assert_eq!(hash, HashAlg::Sha256);
                assert_eq!(wrapped, key);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(parse_wrapped(Algorithm::Aes, &blob(0, &key, &[])).is_err());
        assert_eq!(
            parse_wrapped(Algorithm::Aes, &blob(PKCS11_RSA_AES_WRAP_MAGIC, &key, b"l")).map(|_| ()),
            Err(KspError::NotSupported)
        );
        let mut truncated = blob(PKCS11_RSA_AES_WRAP_MAGIC, &key, &[]);
        truncated.pop();
        assert!(parse_wrapped(Algorithm::Aes, &truncated).is_err());
    }
}
