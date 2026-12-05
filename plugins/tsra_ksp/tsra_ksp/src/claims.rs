// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key attestation claims (`NCryptCreateClaim` / `NCryptVerifyClaim`).
//!
//! A claim proves that a key's private half lives in a TSRA HSM. It carries
//! the HSM's key report, a COSE_Sign1 (ES384) that the partition-identity key
//! signs over the attested public key, the key's attributes (generated or
//! imported, usages) and 128 bytes of caller report data, together with the
//! partition certificate chain (PEM, leaf first). The caller's nonce, zero
//! padded to 128 bytes, is the report data, so a fresh nonce proves
//! freshness.
//!
//! Verification checks the chain's signatures and validity, that its root is
//! the root of this provider's own partition chain (the same trust domain),
//! the report signature against the chain's leaf, the nonce, and that the
//! attested key is the subject key. A remote verifier can do the same with
//! its own trust anchor: the blob is self-contained.

use tsra_api::*;
use x509::X509Certificate;
use x509::X509CertificateOp;

use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;
use crate::ffi::args::Output;
use crate::keys::Material;

/// Caller report data the key report carries.
pub const REPORT_DATA_LEN: usize = 128;
/// "TSCL" claim blob marker and version.
const MAGIC: u32 = 0x4C43_5354;
const VERSION: u32 = 1;
const HEADER_LEN: usize = 16;
/// Certificate slot holding the partition chain.
const CHAIN_SLOT: u8 = 0;

/// A key whose private half the HSM can attest.
enum Attested<'a> {
    Ecc(&'a HsmEccPrivateKey),
    Rsa(&'a HsmRsaPrivateKey),
}

impl Attested<'_> {
    fn of(material: &Material) -> KspResult<Attested<'_>> {
        match material {
            Material::Ecc(m) => m.private.as_ref().map(Attested::Ecc),
            Material::Rsa(m) => m.private.as_ref().map(Attested::Rsa),
            Material::Aes(_)
            | Material::Hmac(_)
            | Material::MlDsa(_)
            | Material::MlKem(_)
            | Material::Secret(_) => None,
        }
        .ok_or(KspError::NotSupported)
    }

    fn report(&self, data: &[u8], out: Option<&mut [u8]>) -> KspResult<usize> {
        Ok(match self {
            Attested::Ecc(key) => HsmKeyManager::generate_key_report(*key, data, out)?,
            Attested::Rsa(key) => HsmKeyManager::generate_key_report(*key, data, out)?,
        })
    }
}

/// The report data for `nonce`: 1 to 128 bytes, zero-padded.
fn report_data(nonce: &[u8]) -> KspResult<[u8; REPORT_DATA_LEN]> {
    if nonce.is_empty() || nonce.len() > REPORT_DATA_LEN {
        return Err(KspError::InvalidParameter);
    }
    let mut data = [0u8; REPORT_DATA_LEN];
    data[..nonce.len()].copy_from_slice(nonce);
    Ok(data)
}

fn encode(report: &[u8], chain: &[u8]) -> KspResult<Vec<u8>> {
    let len = |b: &[u8]| u32::try_from(b.len()).map_err(|_| KspError::Internal);
    let mut blob = Vec::with_capacity(HEADER_LEN + report.len() + chain.len());
    for v in [MAGIC, VERSION, len(report)?, len(chain)?] {
        blob.extend_from_slice(&v.to_le_bytes());
    }
    blob.extend_from_slice(report);
    blob.extend_from_slice(chain);
    Ok(blob)
}

/// A decoded claim blob: the key report and the PEM chain.
struct Claim<'a> {
    report: &'a [u8],
    chain: &'a [u8],
}

fn decode(blob: &[u8]) -> KspResult<Claim<'_>> {
    let word = |i: usize| -> KspResult<usize> {
        let b = blob.get(i * 4..i * 4 + 4).ok_or(KspError::BadData)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    if word(0)? != MAGIC as usize || word(1)? != VERSION as usize {
        return Err(KspError::BadData);
    }
    let (report_len, chain_len) = (word(2)?, word(3)?);
    if report_len == 0
        || chain_len == 0
        || HEADER_LEN
            .checked_add(report_len)
            .and_then(|n| n.checked_add(chain_len))
            != Some(blob.len())
    {
        return Err(KspError::BadData);
    }
    Ok(Claim {
        report: &blob[HEADER_LEN..HEADER_LEN + report_len],
        chain: &blob[HEADER_LEN + report_len..],
    })
}

/// Produces a claim for `material`'s HSM private key into `out`.
pub fn create(
    device: &Device,
    material: &Material,
    nonce: &[u8],
    out: Output<'_>,
) -> KspResult<()> {
    let key = Attested::of(material)?;
    let data = report_data(nonce)?;
    let chain = device.partition.cert_chain(CHAIN_SLOT)?;
    let max_report = key.report(&data, None)?;
    if out.is_query() {
        return out.query(HEADER_LEN + max_report + chain.len());
    }
    let mut report = vec![0u8; max_report];
    let len = key.report(&data, Some(&mut report))?;
    report.truncate(len);
    out.put(&encode(&report, chain.as_bytes())?)
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// The RSA `COSE_Key` `{1: 3, -1: n, -2: e}` the firmware attests.
fn rsa_cose_key(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut decoder = minicbor::Decoder::new(bytes);
    if decoder.map().ok()? != Some(3) {
        return None;
    }
    let (mut kty, mut n, mut e) = (None, None, None);
    for _ in 0..3 {
        match decoder.i8().ok()? {
            1 => kty = Some(decoder.u8().ok()?),
            -1 => n = Some(decoder.bytes().ok()?),
            -2 => e = Some(decoder.bytes().ok()?),
            _ => return None,
        }
    }
    if decoder.position() != bytes.len() || kty != Some(3) {
        return None;
    }
    Some((n?, e?))
}

/// Whether the attested `COSE_Key` is `subject`'s public key.
fn attests(cose_key: &[u8], subject: &Material) -> bool {
    match subject {
        Material::Ecc(m) => {
            tsra_sealing_report::parse_ec2_cose_key_bytes(cose_key).is_ok_and(|k| {
                let curve = match k.curve {
                    tsra_sealing_report::Curve::P256 => 256,
                    tsra_sealing_report::Curve::P384 => 384,
                    tsra_sealing_report::Curve::P521 => 521,
                };
                curve == m.curve.bits() && k.x == m.x && k.y == m.y
            })
        }
        Material::Rsa(m) => rsa_cose_key(cose_key)
            .is_some_and(|(n, e)| strip_zeros(n) == m.modulus && strip_zeros(e) == m.exponent),
        Material::Aes(_)
        | Material::Hmac(_)
        | Material::MlDsa(_)
        | Material::MlKem(_)
        | Material::Secret(_) => false,
    }
}

fn root_spki(chain: &[X509Certificate]) -> KspResult<Vec<u8>> {
    let root = chain.last().ok_or(KspError::BadData)?;
    Ok(root
        .subject_public_key_info_der()
        .map_err(|_| KspError::BadData)?
        .to_vec())
}

/// Verifies that `blob` attests `subject` in an HSM of this provider's
/// trust domain for `nonce`.
pub fn verify(device: &Device, subject: &Material, nonce: &[u8], blob: &[u8]) -> KspResult<()> {
    // Only asymmetric keys are attested.
    if matches!(
        subject,
        Material::Aes(_) | Material::Hmac(_) | Material::Secret(_)
    ) {
        return Err(KspError::NotSupported);
    }
    let data = report_data(nonce)?;
    let claim = decode(blob)?;
    let chain = X509Certificate::from_pem_stack(claim.chain).map_err(|_| KspError::BadData)?;
    let leaf = chain.first().ok_or(KspError::BadData)?;
    let root_first: Vec<Vec<u8>> = chain.iter().rev().map(|c| c.as_der().to_vec()).collect();
    tsra_sealing_report::verify_certificate_chain(&root_first)
        .map_err(|_| KspError::BadSignature)?;
    let ours = X509Certificate::from_pem_stack(device.partition.cert_chain(CHAIN_SLOT)?.as_bytes())
        .map_err(|_| KspError::Internal)?;
    if root_spki(&chain)? != root_spki(&ours)? {
        return Err(KspError::BadSignature);
    }
    let report = tsra_sealing_report::verify_key_report_bytes(claim.report, leaf.as_der())
        .map_err(|_| KspError::BadSignature)?;
    let cose_key = report
        .public_key
        .get(..usize::from(report.public_key_size))
        .ok_or(KspError::BadData)?;
    if report.report_data != data.as_slice() || !attests(cose_key, subject) {
        return Err(KspError::BadSignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_pad_to_the_report_data() {
        let data = report_data(b"nonce").expect("nonce");
        assert_eq!(&data[..5], b"nonce");
        assert!(data[5..].iter().all(|&b| b == 0));
        assert!(report_data(&[1; REPORT_DATA_LEN]).is_ok());
        assert!(report_data(&[]).is_err());
        assert!(report_data(&[1; REPORT_DATA_LEN + 1]).is_err());
    }

    #[test]
    fn blobs_round_trip_and_reject_bad_framing() {
        let blob = encode(b"report", b"chain").expect("encode");
        let claim = decode(&blob).expect("decode");
        assert_eq!((claim.report, claim.chain), (&b"report"[..], &b"chain"[..]));
        let mut bad = blob.clone();
        bad[0] ^= 1;
        assert!(decode(&bad).is_err(), "magic");
        assert!(decode(&blob[..blob.len() - 1]).is_err(), "truncated");
        let mut long = blob.clone();
        long.push(0);
        assert!(decode(&long).is_err(), "trailing bytes");
        assert!(
            decode(&encode(b"", b"chain").expect("encode")).is_err(),
            "empty report"
        );
    }

    #[test]
    fn rsa_cose_keys_parse_strictly() {
        // {1: 3, -1: h'C1C2', -2: h'010001'}
        let key = [
            0xA3, 0x01, 0x03, 0x20, 0x42, 0xC1, 0xC2, 0x21, 0x43, 0x01, 0x00, 0x01,
        ];
        assert_eq!(
            rsa_cose_key(&key),
            Some((&[0xC1, 0xC2][..], &[1, 0, 1][..]))
        );
        let mut ec2 = key;
        ec2[2] = 0x02;
        assert_eq!(rsa_cose_key(&ec2), None, "EC2 key type");
        assert_eq!(
            rsa_cose_key(&[key.as_slice(), &[0]].concat()),
            None,
            "trailing bytes"
        );
        // {1: 3, -1: h'C1C2', -1: h'010001'}
        let mut duplicate = key;
        duplicate[7] = 0x20;
        assert_eq!(rsa_cose_key(&duplicate), None, "duplicate label");
    }
}
