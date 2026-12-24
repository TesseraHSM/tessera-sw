// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key blob formats.
//!
//! - `BCRYPT_ECCKEY_BLOB` public blobs (`ECCPUBLICBLOB` / `PUBLICBLOB`).
//! - The provider's masked-key blob (`TsraMaskedKeyBlob`, also accepted as
//!   `OpaqueKeyBlob`): a self-describing envelope around a device-masked key.
//!   It is useless outside the HSM partition that masked it, so exporting it
//!   never exposes key material; it serves backup and restore.

use crate::algorithms::Algorithm;
use crate::algorithms::Curve;
use crate::algorithms::SessionMode;
use crate::cng::*;
use crate::error::KspError;
use crate::error::KspResult;

/// Size of the `BCRYPT_ECCKEY_BLOB` header.
const ECC_BLOB_HEADER: usize = 8;

fn read_u32(bytes: &[u8], offset: usize) -> KspResult<u32> {
    let b = bytes.get(offset..offset + 4).ok_or(KspError::BadData)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Public magic for an EC key of `alg` on `curve`.
pub fn ecc_public_magic(alg: Algorithm, curve: Curve) -> u32 {
    let ecdsa = matches!(alg, Algorithm::Ecdsa(_));
    match (ecdsa, curve) {
        (true, Curve::P256) => ECDSA_P256_PUBLIC_MAGIC,
        (true, Curve::P384) => ECDSA_P384_PUBLIC_MAGIC,
        (true, Curve::P521) => ECDSA_P521_PUBLIC_MAGIC,
        (false, Curve::P256) => ECDH_P256_PUBLIC_MAGIC,
        (false, Curve::P384) => ECDH_P384_PUBLIC_MAGIC,
        (false, Curve::P521) => ECDH_P521_PUBLIC_MAGIC,
    }
}

/// Encodes an EC public key as `BCRYPT_ECCKEY_BLOB || X || Y`.
pub fn encode_ecc_public(alg: Algorithm, curve: Curve, x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ECC_BLOB_HEADER + x.len() + y.len());
    out.extend_from_slice(&ecc_public_magic(alg, curve).to_le_bytes());
    out.extend_from_slice(&(curve.coordinate_len() as u32).to_le_bytes());
    out.extend_from_slice(x);
    out.extend_from_slice(y);
    out
}

/// A decoded EC public blob.
pub struct EccPublicBlob {
    pub algorithm: Algorithm,
    pub curve: Curve,
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

/// Decodes `BCRYPT_ECCKEY_BLOB || X || Y` (named-curve or generic magic).
pub fn decode_ecc_public(blob: &[u8]) -> KspResult<EccPublicBlob> {
    let magic = read_u32(blob, 0)?;
    let coord = read_u32(blob, 4)? as usize;
    let curve = match coord {
        32 => Curve::P256,
        48 => Curve::P384,
        66 => Curve::P521,
        _ => return Err(KspError::BadData),
    };
    let (algorithm, expected) = match magic {
        ECDSA_P256_PUBLIC_MAGIC => (Algorithm::Ecdsa(Some(Curve::P256)), Some(Curve::P256)),
        ECDSA_P384_PUBLIC_MAGIC => (Algorithm::Ecdsa(Some(Curve::P384)), Some(Curve::P384)),
        ECDSA_P521_PUBLIC_MAGIC => (Algorithm::Ecdsa(Some(Curve::P521)), Some(Curve::P521)),
        ECDH_P256_PUBLIC_MAGIC => (Algorithm::Ecdh(Some(Curve::P256)), Some(Curve::P256)),
        ECDH_P384_PUBLIC_MAGIC => (Algorithm::Ecdh(Some(Curve::P384)), Some(Curve::P384)),
        ECDH_P521_PUBLIC_MAGIC => (Algorithm::Ecdh(Some(Curve::P521)), Some(Curve::P521)),
        ECDSA_PUBLIC_GENERIC_MAGIC => (Algorithm::Ecdsa(None), None),
        ECDH_PUBLIC_GENERIC_MAGIC => (Algorithm::Ecdh(None), None),
        _ => return Err(KspError::BadType),
    };
    if expected.is_some_and(|c| c != curve) {
        return Err(KspError::BadData);
    }
    if blob.len() != ECC_BLOB_HEADER + 2 * coord {
        return Err(KspError::BadData);
    }
    let x = blob[ECC_BLOB_HEADER..ECC_BLOB_HEADER + coord].to_vec();
    let y = blob[ECC_BLOB_HEADER + coord..].to_vec();
    Ok(EccPublicBlob {
        algorithm,
        curve,
        x,
        y,
    })
}

const MASKED_MAGIC: &[u8; 4] = b"TSMK";
/// Version 1 carries the masked key; version 2 adds the public key, which a
/// post-quantum masked key does not let the device recompute.
const MASKED_VERSION: u16 = 1;
const MASKED_VERSION_WITH_PUBLIC: u16 = 2;
const MAX_MASKED_BLOB: usize = 64 * 1024;

/// Contents of a `TsraMaskedKeyBlob`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskedKeyBlob {
    pub algorithm: Algorithm,
    pub mode: SessionMode,
    pub aes_flavor: u8,
    pub masked: Vec<u8>,
    /// The encoded public key of a post-quantum key; empty otherwise.
    pub public: Vec<u8>,
}

impl MaskedKeyBlob {
    /// Length of the encoding of a blob with these parts.
    pub fn encoded_len(algorithm: Algorithm, masked_len: usize, public_len: usize) -> usize {
        let public = if public_len == 0 { 0 } else { 4 + public_len };
        10 + algorithm.name().len() + 4 + masked_len + public
    }

    pub fn encode(&self) -> Vec<u8> {
        let name = self.algorithm.name().as_bytes();
        let version = if self.public.is_empty() {
            MASKED_VERSION
        } else {
            MASKED_VERSION_WITH_PUBLIC
        };
        let mut out = Vec::with_capacity(Self::encoded_len(
            self.algorithm,
            self.masked.len(),
            self.public.len(),
        ));
        out.extend_from_slice(MASKED_MAGIC);
        out.extend_from_slice(&version.to_le_bytes());
        out.push(match self.mode {
            SessionMode::Legacy => 1,
            SessionMode::Ex => 2,
        });
        out.push(self.aes_flavor);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&(self.masked.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.masked);
        if !self.public.is_empty() {
            out.extend_from_slice(&(self.public.len() as u32).to_le_bytes());
            out.extend_from_slice(&self.public);
        }
        out
    }

    pub fn decode(blob: &[u8]) -> KspResult<Self> {
        let bad = KspError::BadData;
        if blob.len() > MAX_MASKED_BLOB || blob.len() < 10 || &blob[..4] != MASKED_MAGIC {
            return Err(bad);
        }
        let with_public = match u16::from_le_bytes([blob[4], blob[5]]) {
            MASKED_VERSION => false,
            MASKED_VERSION_WITH_PUBLIC => true,
            _ => return Err(bad),
        };
        let mode = match blob[6] {
            1 => SessionMode::Legacy,
            2 => SessionMode::Ex,
            _ => return Err(bad),
        };
        let aes_flavor = blob[7];
        let name_len = u16::from_le_bytes([blob[8], blob[9]]) as usize;
        let name = blob.get(10..10 + name_len).ok_or(bad)?;
        let name = std::str::from_utf8(name).map_err(|_| bad)?;
        let algorithm = Algorithm::parse_key(name).ok_or(KspError::BadType)?;
        let rest = &blob[10 + name_len..];
        let len = read_u32(rest, 0)? as usize;
        let masked = rest.get(4..4 + len).ok_or(bad)?.to_vec();
        let rest = &rest[4 + len..];
        let public = if with_public {
            let public_len = read_u32(rest, 0)? as usize;
            if rest.len() != 4 + public_len || public_len == 0 {
                return Err(bad);
            }
            rest[4..].to_vec()
        } else {
            if !rest.is_empty() {
                return Err(bad);
            }
            Vec::new()
        };
        if masked.is_empty() {
            return Err(bad);
        }
        Ok(Self {
            algorithm,
            mode,
            aes_flavor,
            masked,
            public,
        })
    }
}

/// Size of the `BCRYPT_PARAMETER_SET_KEY_BLOB` header.
const PQ_BLOB_HEADER: usize = 12;

/// A `BCRYPT_PARAMETER_SET_KEY_BLOB` (`PQDSAPUBLICBLOB`, `MLKEMPUBLICBLOB`):
/// the header, the NUL-terminated UTF-16 parameter set name and the key.
pub fn encode_pq_public(magic: u32, parameter_set: &str, key: &[u8]) -> Vec<u8> {
    let name: Vec<u8> = parameter_set
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut out = Vec::with_capacity(PQ_BLOB_HEADER + name.len() + key.len());
    out.extend_from_slice(&magic.to_le_bytes());
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(&name);
    out.extend_from_slice(key);
    out
}

/// A decoded `BCRYPT_PARAMETER_SET_KEY_BLOB`.
#[derive(Debug, PartialEq, Eq)]
pub struct PqPublicBlob {
    pub magic: u32,
    pub parameter_set: String,
    pub key: Vec<u8>,
}

pub fn decode_pq_public(blob: &[u8]) -> KspResult<PqPublicBlob> {
    let bad = KspError::BadData;
    let magic = read_u32(blob, 0)?;
    let name_len = read_u32(blob, 4)? as usize;
    let key_len = read_u32(blob, 8)? as usize;
    if name_len < 2
        || !name_len.is_multiple_of(2)
        || blob.len()
            != PQ_BLOB_HEADER
                .saturating_add(name_len)
                .saturating_add(key_len)
    {
        return Err(bad);
    }
    let units: Vec<u16> = blob[PQ_BLOB_HEADER..PQ_BLOB_HEADER + name_len]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let (nul, name) = units.split_last().ok_or(bad)?;
    if *nul != 0 || name.contains(&0) {
        return Err(bad);
    }
    Ok(PqPublicBlob {
        magic,
        parameter_set: String::from_utf16(name).map_err(|_| bad)?,
        key: blob[PQ_BLOB_HEADER + name_len..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecc_public_blobs_round_trip() {
        for curve in Curve::ALL {
            let n = curve.coordinate_len();
            let (x, y) = (vec![1u8; n], vec![2u8; n]);
            for alg in [Algorithm::Ecdsa(Some(curve)), Algorithm::Ecdh(Some(curve))] {
                let blob = encode_ecc_public(alg, curve, &x, &y);
                let decoded = decode_ecc_public(&blob).expect("decode");
                assert_eq!(decoded.algorithm, alg);
                assert_eq!(decoded.curve, curve);
                assert_eq!((decoded.x, decoded.y), (x.clone(), y.clone()));
            }
        }
    }

    #[test]
    fn ecc_public_blob_rejects_inconsistent_input() {
        let blob = encode_ecc_public(
            Algorithm::Ecdsa(Some(Curve::P256)),
            Curve::P256,
            &[1; 32],
            &[2; 32],
        );
        assert!(decode_ecc_public(&blob[..blob.len() - 1]).is_err());
        let mut wrong_size = blob.clone();
        wrong_size[4] = 48;
        assert!(decode_ecc_public(&wrong_size).is_err());
        let mut generic = blob.clone();
        generic[..4].copy_from_slice(&ECDSA_PUBLIC_GENERIC_MAGIC.to_le_bytes());
        assert_eq!(
            decode_ecc_public(&generic).expect("generic").algorithm,
            Algorithm::Ecdsa(None)
        );
        let mut unknown = blob;
        unknown[0] ^= 0xFF;
        assert_eq!(
            decode_ecc_public(&unknown).map(|_| ()),
            Err(KspError::BadType)
        );
    }

    #[test]
    fn masked_blobs_round_trip_and_validate() {
        let blob = MaskedKeyBlob {
            algorithm: Algorithm::Aes,
            mode: SessionMode::Ex,
            aes_flavor: 1,
            masked: vec![9; 100],
            public: Vec::new(),
        };
        let encoded = blob.encode();
        assert_eq!(u16::from_le_bytes([encoded[4], encoded[5]]), MASKED_VERSION);
        assert_eq!(MaskedKeyBlob::decode(&encoded), Ok(blob));
        assert!(MaskedKeyBlob::decode(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(MaskedKeyBlob::decode(&trailing).is_err());
        let mut bad = encoded.clone();
        bad[6] = 7;
        assert!(MaskedKeyBlob::decode(&bad).is_err());
        assert!(MaskedKeyBlob::decode(b"TSMK").is_err());

        let post_quantum = MaskedKeyBlob {
            algorithm: Algorithm::MlDsa,
            mode: SessionMode::Ex,
            aes_flavor: 0,
            masked: vec![1; 50],
            public: vec![2; 1312],
        };
        let encoded = post_quantum.encode();
        assert_eq!(
            u16::from_le_bytes([encoded[4], encoded[5]]),
            MASKED_VERSION_WITH_PUBLIC
        );
        assert_eq!(
            encoded.len(),
            MaskedKeyBlob::encoded_len(Algorithm::MlDsa, 50, 1312)
        );
        assert_eq!(MaskedKeyBlob::decode(&encoded), Ok(post_quantum));
        assert!(MaskedKeyBlob::decode(&encoded[..encoded.len() - 1]).is_err());

        // Shared secrets travel as key-derivation keys.
        let secret = MaskedKeyBlob {
            algorithm: Algorithm::Kdf(crate::algorithms::Kdf::Hkdf),
            mode: SessionMode::Ex,
            aes_flavor: 0,
            masked: vec![3; 264],
            public: Vec::new(),
        };
        let encoded = secret.encode();
        assert_eq!(
            encoded.len(),
            MaskedKeyBlob::encoded_len(secret.algorithm, 264, 0)
        );
        assert_eq!(MaskedKeyBlob::decode(&encoded), Ok(secret));
    }

    #[test]
    fn pq_public_blobs_round_trip_and_validate() {
        let blob = encode_pq_public(ML_DSA_PUBLIC_MAGIC, "65", &[7; 1952]);
        // The parameter set is NUL-terminated UTF-16 after the header.
        assert_eq!(&blob[4..8], &6u32.to_le_bytes());
        assert_eq!(&blob[12..18], &[b'6', 0, b'5', 0, 0, 0]);
        let decoded = decode_pq_public(&blob).expect("decode");
        assert_eq!(decoded.magic, ML_DSA_PUBLIC_MAGIC);
        assert_eq!(decoded.parameter_set, "65");
        assert_eq!(decoded.key, vec![7; 1952]);
        assert!(decode_pq_public(&blob[..blob.len() - 1]).is_err());
        assert!(decode_pq_public(&blob[..11]).is_err());
        let mut unterminated = blob;
        unterminated[16] = b'7';
        assert!(decode_pq_public(&unterminated).is_err());
    }
}
