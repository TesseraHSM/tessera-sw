// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key derivation from shared secrets: ECDH secret handles
//! (`NCryptDeriveKey`) and ML-KEM shared secrets imported as key-derivation
//! keys (`NCryptKeyDerivation`).
//!
//! The derived key never leaves the HSM in plaintext: the caller receives it
//! masked by the HSM in a `TsraMaskedKeyBlob`, which `NCryptImportKey` turns
//! back into a key (and can persist under a name). Derivation is
//! deterministic, so both parties of an agreement derive the same key.
//!
//! Interoperability: RFC 5869 and SP 800-56C feed the KDF the big-endian Z
//! of SP 800-56A. Firmware without the fix feeds it the ECDH secret in
//! device byte order instead (little-endian; legacy partitions word-pad
//! P-521 secrets to 68 bytes), so its keys match only keys other TSRA HSMs
//! derive (for P-521, only in the same session mode). Production firmware
//! 3.4.6 and later reads the standard Z, but keys SP 800-108 with an
//! AES-256 key HKDF first derives from Z, so only its HKDF keys are
//! standard. [`probe`] finds out which input the HSM uses, once per
//! connection: the FIPS policy offers a KDF only over the standard Z (see
//! `Policy::supports_kdf`), and the `TsraKdfInput` provider property
//! reports it.
//!
//! An absent HKDF salt is sent as the RFC 5869 default, HashLen zero bytes:
//! production firmware substitutes 256 zero bytes for an absent salt, which
//! HMAC hashes into a different extraction key.

use tsra_api::*;
use tsra_crypto::DeriveOp;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;
use tsra_crypto::PrivateKey;

use super::Material;
use super::aes::AesMaterial;
use super::aes::CipherSpec;
use super::ecc::EccMaterial;
use super::ecc::EccRole;
use super::hmac::HmacMaterial;
use crate::algorithms::Algorithm;
use crate::algorithms::ChainingMode;
use crate::algorithms::Curve;
use crate::algorithms::HashAlg;
use crate::algorithms::HmacHash;
use crate::algorithms::Kdf;
use crate::algorithms::SessionMode;
use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;

/// AES key sizes a KDF can produce.
pub const AES_SIZES: [u32; 3] = [128, 192, 256];

/// A key-derivation key: a shared secret held in the HSM.
pub struct SecretMaterial {
    pub secret: HsmGenericSecretKey,
}

impl SecretMaterial {
    /// Authenticates a masked shared secret on the device.
    pub fn unmask(session: &HsmSession, masked: &[u8]) -> KspResult<Self> {
        let secret = HsmKeyManager::unmask_key(
            session,
            &mut HsmGenericSecretKeyUnmaskAlgo::default(),
            masked,
        )?;
        if secret.kind() != HsmKeyKind::SharedSecret || !secret.can_derive() {
            return Err(KspError::BadKey);
        }
        Ok(Self { secret })
    }

    pub fn masked(&self) -> KspResult<Vec<u8>> {
        Ok(self.secret.masked_key_vec()?)
    }

    pub fn bits(&self) -> u32 {
        self.secret.bits()
    }
}

/// A validated derivation request.
#[derive(Debug)]
pub struct DeriveSpec {
    pub kdf: Kdf,
    pub hash: HashAlg,
    /// HKDF salt, or SP 800-108 label.
    pub salt_or_label: Option<Vec<u8>>,
    /// HKDF info, or SP 800-108 context.
    pub info_or_context: Option<Vec<u8>>,
    /// AES or HMAC.
    pub target: Algorithm,
    pub bits: u32,
}

fn hmac_kind(hash: HmacHash) -> HsmKeyKind {
    match hash {
        HmacHash::Sha256 => HsmKeyKind::HmacSha256,
        HmacHash::Sha384 => HsmKeyKind::HmacSha384,
        HmacHash::Sha512 => HsmKeyKind::HmacSha512,
    }
}

/// The HKDF salt sent for `salt`: the caller's, or for none or an empty one
/// the RFC 5869 default, HashLen zero bytes. Every zero salt no longer than
/// the hash block extracts the same key, so the default is sent explicitly
/// rather than left to firmware that substitutes a longer one.
fn hkdf_salt(hash: HashAlg, salt: Option<&[u8]>) -> Vec<u8> {
    match salt {
        Some(salt) if !salt.is_empty() => salt.to_vec(),
        _ => vec![0; hash.digest_len()],
    }
}

/// Derives the key `spec` describes from `secret`.
pub fn derive(
    device: &Device,
    secret: &HsmGenericSecretKey,
    spec: &DeriveSpec,
) -> KspResult<Material> {
    let builder = HsmKeyPropsBuilder::default()
        .class(HsmKeyClass::Secret)
        .bits(spec.bits)
        // Masked under the partition key, so the derived key outlives the
        // session that derived it.
        .is_session(false);
    let props = match spec.target {
        Algorithm::Aes => builder
            .key_kind(HsmKeyKind::Aes)
            .can_encrypt(true)
            .can_decrypt(true),
        Algorithm::Hmac(hash) => builder
            .key_kind(hmac_kind(hash))
            .can_sign(true)
            .can_verify(true),
        _ => return Err(KspError::NotSupported),
    }
    .build()?;
    let session = &device.session;
    let hash = spec.hash.to_hsm();
    let first = spec.salt_or_label.as_deref();
    let second = spec.info_or_context.as_deref();
    let derived: HsmGenericSecretKey = match spec.kdf {
        Kdf::Hkdf => {
            let salt = hkdf_salt(spec.hash, first);
            HsmKeyManager::derive_key(
                session,
                &mut HsmHkdfAlgo::new(hash, Some(salt.as_slice()), second)?,
                secret,
                props,
            )?
        }
        Kdf::Sp800108CtrHmac => HsmKeyManager::derive_key(
            session,
            &mut HsmKbkdfAlgo::new(hash, first, second)?,
            secret,
            props,
        )?,
    };
    Ok(match spec.target {
        Algorithm::Aes => Material::Aes(AesMaterial::from_plain(HsmAesKey::try_from(derived)?)),
        _ => Material::Hmac(HmacMaterial::from_key(HsmHmacKey::try_from(derived)?)?),
    })
}

/// The input the HSM KDFs read from an agreed secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfInput {
    /// The big-endian Z of SP 800-56A, as RFC 5869 and SP 800-56C specify.
    StandardZ,
    /// The standard Z for HKDF; SP 800-108 reads an AES-256 key HKDF
    /// derives from it first, with no salt and the SP 800-108 context as
    /// info (production firmware 3.4.6 and later).
    HkdfKdk,
    /// Z in device (little-endian) byte order, word-padded to 68 bytes for
    /// P-521 on legacy partitions.
    DeviceOrder,
    /// Neither; derived keys match only keys other TSRA HSMs derive.
    Unrecognized,
}

impl KdfInput {
    pub fn name(self) -> &'static str {
        match self {
            KdfInput::StandardZ => "StandardZ",
            KdfInput::HkdfKdk => "HkdfKdk",
            KdfInput::DeviceOrder => "DeviceOrder",
            KdfInput::Unrecognized => "Unrecognized",
        }
    }

    /// Whether `kdf` reads the standard Z, so its keys match the keys any
    /// standard implementation derives from the same agreement.
    pub fn standard(self, kdf: Kdf) -> bool {
        match self {
            KdfInput::StandardZ => true,
            KdfInput::HkdfKdk => kdf == Kdf::Hkdf,
            KdfInput::DeviceOrder | KdfInput::Unrecognized => false,
        }
    }
}

/// P-521's 66-byte Z tells every input apart, padding included.
const PROBE_CURVE: Curve = Curve::P521;
const ZERO_BLOCK: [u8; 16] = [0; 16];
/// The SP 800-108 probe's label and context: distinct, and both present, as
/// firmware may refuse a derivation with neither.
const PROBE_LABEL: &[u8] = b"TSRA KDF probe label";
const PROBE_CONTEXT: &[u8] = b"TSRA KDF probe context";

/// The check value of the AES-256 key `kdf` derives with SHA-256 from
/// `secret` in the HSM, given the salt and info or label and context: the
/// key's encryption of a zero block.
fn derived_check_value(
    device: &Device,
    secret: &HsmGenericSecretKey,
    kdf: Kdf,
    first: Option<&[u8]>,
    second: Option<&[u8]>,
) -> KspResult<[u8; 16]> {
    let spec = DeriveSpec {
        kdf,
        hash: HashAlg::Sha256,
        salt_or_label: first.map(<[u8]>::to_vec),
        info_or_context: second.map(<[u8]>::to_vec),
        target: Algorithm::Aes,
        bits: 256,
    };
    let Material::Aes(key) = derive(device, secret, &spec)? else {
        return Err(KspError::Internal);
    };
    let mut iv = ZERO_BLOCK;
    let block = CipherSpec::Block {
        mode: ChainingMode::Cbc,
        iv: Some(&mut iv[..]),
        padding: false,
    };
    let mut check = [0u8; 16];
    key.crypt(block, &ZERO_BLOCK, &mut check, true)?;
    Ok(check)
}

/// The check value of the AES-256 key HKDF-SHA256 derives from `secret` in
/// the HSM with the default salt and no info: the key's encryption of a
/// zero block. Equal secrets give equal check values; the secrets stay in
/// the HSM.
pub fn device_check_value(device: &Device, secret: &HsmGenericSecretKey) -> KspResult<[u8; 16]> {
    derived_check_value(device, secret, Kdf::Hkdf, None, None)
}

/// Finds the input the HSM KDFs read: agrees a secret between ephemeral
/// HSM and host keys, derives an AES-256 key from it with HKDF-SHA256 in
/// the HSM, and compares the key's check value with keys the host derives
/// from each candidate input. When HKDF reads the standard Z on a legacy
/// partition, which alone offers SP 800-108, an SP 800-108 key is checked
/// the same way.
pub fn probe(device: &Device) -> KspResult<KdfInput> {
    let host = tsra_crypto::EccPrivateKey::from_curve(tsra_crypto::EccCurve::P521)?;
    let host_public = host.public_key()?;
    let mut host_der = vec![0u8; host_public.to_bytes(None)?];
    host_public.to_bytes(Some(&mut host_der))?;
    let peer = EccMaterial::from_public_der(PROBE_CURVE, EccRole::Derive, &host_der)?;
    let mine = EccMaterial::generate(&device.session, PROBE_CURVE, EccRole::Derive, &[])?;
    let secret = mine.agree(&device.session, &peer)?;
    let check = device_check_value(device, &secret)?;

    let device_public = tsra_crypto::EccPublicKey::from_bytes(&mine.public_der)?;
    let len = PROBE_CURVE.coordinate_len();
    let mut z = vec![0u8; len];
    tsra_crypto::EcdhAlgo::new(&device_public)
        .derive(&host, len)?
        .to_bytes(Some(&mut z))?;
    let input = classify(&z, |ikm| Ok(check_value(ikm)? == check))?;
    if input != KdfInput::StandardZ || device.mode != SessionMode::Legacy {
        return Ok(input);
    }
    let check = derived_check_value(
        device,
        &secret,
        Kdf::Sp800108CtrHmac,
        Some(PROBE_LABEL),
        Some(PROBE_CONTEXT),
    )?;
    classify_sp800_108(&z, |key| Ok(sp800_108_check_value(key)? == check))
}

/// The AES-256 key HKDF-SHA256 derives from `ikm` with no salt and `info`.
fn hkdf_sha256(ikm: &[u8], info: Option<&[u8]>) -> KspResult<tsra_crypto::GenericSecretKey> {
    let hash = tsra_crypto::HashAlgo::sha256();
    Ok(
        tsra_crypto::HkdfAlgo::new(tsra_crypto::HkdfMode::ExtractAndExpand, &hash, None, info)
            .derive(&tsra_crypto::GenericSecretKey::from_bytes(ikm)?, 32)?,
    )
}

/// The check value of the AES-256 key `okm`: its encryption of a zero
/// block.
fn key_check_value(okm: &tsra_crypto::GenericSecretKey) -> KspResult<[u8; 16]> {
    let mut key = [0u8; 32];
    okm.to_bytes(Some(&mut key))?;
    let out = tsra_crypto::Encrypter::encrypt_vec(
        &mut tsra_crypto::AesCbcAlgo::with_no_padding(&ZERO_BLOCK),
        &tsra_crypto::AesKey::from_bytes(&key)?,
        &ZERO_BLOCK,
    )?;
    out.try_into().map_err(|_| KspError::Internal)
}

/// The check value of the AES-256 key HKDF-SHA256 derives from `ikm` with
/// no salt or info: the key's encryption of a zero block.
fn check_value(ikm: &[u8]) -> KspResult<[u8; 16]> {
    key_check_value(&hkdf_sha256(ikm, None)?)
}

/// The key production firmware 3.4.6 and later keys the probe's SP 800-108
/// with: the AES-256 key HKDF-SHA256 derives from `z` with no salt and the
/// SP 800-108 context as info.
fn hkdf_kdk(z: &[u8]) -> KspResult<Vec<u8>> {
    let mut kdk = vec![0u8; 32];
    hkdf_sha256(z, Some(PROBE_CONTEXT))?.to_bytes(Some(&mut kdk))?;
    Ok(kdk)
}

/// The check value of the AES-256 key SP 800-108 (counter mode, HMAC-SHA256,
/// as CNG formats it) derives from `key` with the probe's label and context.
fn sp800_108_check_value(key: &[u8]) -> KspResult<[u8; 16]> {
    let okm = tsra_crypto::KbkdfAlgo::with_len(
        tsra_crypto::HashAlgo::sha256(),
        Some(PROBE_LABEL.to_vec()),
        Some(PROBE_CONTEXT.to_vec()),
    )
    .derive(&tsra_crypto::GenericSecretKey::from_bytes(key)?, 32)?;
    key_check_value(&okm)
}

/// Which input for the standard `z` reproduces the HSM's key.
fn classify(z: &[u8], reproduces: impl Fn(&[u8]) -> KspResult<bool>) -> KspResult<KdfInput> {
    let reversed: Vec<u8> = z.iter().rev().copied().collect();
    let mut padded = reversed.clone();
    padded.resize(z.len().div_ceil(4) * 4, 0);
    for (input, ikm) in [
        (KdfInput::StandardZ, z),
        (KdfInput::DeviceOrder, &reversed[..]),
        (KdfInput::DeviceOrder, &padded[..]),
    ] {
        if reproduces(ikm)? {
            return Ok(input);
        }
    }
    Ok(KdfInput::Unrecognized)
}

/// Which key for the standard `z`, which HKDF reads, reproduces the HSM's
/// SP 800-108 key.
fn classify_sp800_108(
    z: &[u8],
    reproduces: impl Fn(&[u8]) -> KspResult<bool>,
) -> KspResult<KdfInput> {
    if reproduces(z)? {
        return Ok(KdfInput::StandardZ);
    }
    if reproduces(&hkdf_kdk(z)?)? {
        return Ok(KdfInput::HkdfKdk);
    }
    Ok(KdfInput::Unrecognized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_recognizes_each_kdf_input() {
        let z: Vec<u8> = (1..=66).collect();
        let reversed: Vec<u8> = z.iter().rev().copied().collect();
        let mut padded = reversed.clone();
        padded.extend([0, 0]);
        for (hsm_ikm, expected) in [
            (&z, KdfInput::StandardZ),
            (&reversed, KdfInput::DeviceOrder),
            (&padded, KdfInput::DeviceOrder),
            (&vec![0xA5; 66], KdfInput::Unrecognized),
        ] {
            // The host stands in for an HSM that reads `hsm_ikm`.
            let hsm_check = check_value(hsm_ikm).expect("check value");
            assert_eq!(
                classify(&z, |ikm| Ok(check_value(ikm)? == hsm_check)),
                Ok(expected)
            );
        }
        assert_eq!(
            classify(&z, |_| Err(KspError::DeviceNotReady)),
            Err(KspError::DeviceNotReady),
            "probe failures are not classified"
        );
    }

    #[test]
    fn classify_sp800_108_recognizes_each_key() {
        let z: Vec<u8> = (1..=66).collect();
        let kdk = hkdf_kdk(&z).expect("KDK");
        for (hsm_key, expected) in [
            (&z, KdfInput::StandardZ),
            (&kdk, KdfInput::HkdfKdk),
            (&vec![0xA5; 66], KdfInput::Unrecognized),
        ] {
            // The host stands in for an HSM whose SP 800-108 reads `hsm_key`.
            let hsm_check = sp800_108_check_value(hsm_key).expect("check value");
            assert_eq!(
                classify_sp800_108(&z, |key| Ok(sp800_108_check_value(key)? == hsm_check)),
                Ok(expected)
            );
        }
        assert_eq!(
            classify_sp800_108(&z, |_| Err(KspError::DeviceNotReady)),
            Err(KspError::DeviceNotReady),
            "probe failures are not classified"
        );
    }

    #[test]
    fn hkdf_salt_extracts_like_the_rfc_5869_default() {
        let ikm = tsra_crypto::GenericSecretKey::from_bytes(&[7; 66]).expect("IKM");
        for (hash, algo) in [
            (HashAlg::Sha256, tsra_crypto::HashAlgo::sha256()),
            (HashAlg::Sha384, tsra_crypto::HashAlgo::sha384()),
            (HashAlg::Sha512, tsra_crypto::HashAlgo::sha512()),
        ] {
            let okm = |salt: Option<&[u8]>| {
                let mode = tsra_crypto::HkdfMode::ExtractAndExpand;
                let okm = tsra_crypto::HkdfAlgo::new(mode, &algo, salt, None)
                    .derive(&ikm, 32)
                    .expect("HKDF");
                let mut out = [0u8; 32];
                okm.to_bytes(Some(&mut out)).expect("OKM");
                out
            };
            for salt in [None, Some(&[] as &[u8])] {
                let sent = hkdf_salt(hash, salt);
                assert_eq!(okm(Some(sent.as_slice())), okm(None), "{hash:?}");
            }
        }
        assert_eq!(hkdf_salt(HashAlg::Sha256, Some(&b"salt"[..])), b"salt");
    }
}
