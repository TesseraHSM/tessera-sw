// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ECDSA and ECDH keys (NIST P-256, P-384, P-521).
//!
//! Private keys are generated in and used only by the HSM. Verification and
//! public-key validation run on the host through CNG, which saves a device
//! round trip for operations that involve no secret.

use tsra_api::*;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;

use crate::algorithms::Curve;
use crate::error::KspError;
use crate::error::KspResult;

/// What an EC private key may do; the HSM keeps the two roles apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EccRole {
    Sign,
    Derive,
}

/// An EC key: the HSM private key (absent for public-only keys) and its
/// public point.
pub struct EccMaterial {
    pub curve: Curve,
    pub role: EccRole,
    pub private: Option<HsmEccPrivateKey>,
    /// SubjectPublicKeyInfo DER.
    pub public_der: Vec<u8>,
    /// Big-endian coordinates, each exactly `curve.coordinate_len()` bytes.
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

fn crypto_curve(curve: Curve) -> tsra_crypto::EccCurve {
    match curve {
        Curve::P256 => tsra_crypto::EccCurve::P256,
        Curve::P384 => tsra_crypto::EccCurve::P384,
        Curve::P521 => tsra_crypto::EccCurve::P521,
    }
}

fn left_pad(bytes: &[u8], len: usize) -> KspResult<Vec<u8>> {
    if bytes.len() > len {
        return Err(KspError::BadKey);
    }
    let mut out = vec![0u8; len - bytes.len()];
    out.extend_from_slice(bytes);
    Ok(out)
}

/// The digest ECDSA signs on `curve`: its leftmost order-length bits
/// (FIPS 186-5, 6.4.1), as every verifier takes them. Exact in bytes for
/// P-256 and P-384; P-521's order is longer than any digest the HSM signs.
fn ecdsa_digest(curve: Curve, hash: &[u8]) -> &[u8] {
    &hash[..hash.len().min(curve.bits() as usize / 8)]
}

/// Extracts fixed-width coordinates from an SPKI DER public key.
pub fn coordinates(curve: Curve, der: &[u8]) -> KspResult<(Vec<u8>, Vec<u8>)> {
    let key = tsra_crypto::DerEccPublicKey::from_der(der).map_err(|_| KspError::BadKey)?;
    Ok((
        left_pad(key.x(), curve.coordinate_len())?,
        left_pad(key.y(), curve.coordinate_len())?,
    ))
}

fn props(curve: Curve, role: EccRole, private: bool, label: &[u8]) -> KspResult<HsmKeyProps> {
    let sign = role == EccRole::Sign;
    let mut builder = HsmKeyPropsBuilder::default()
        .class(if private {
            HsmKeyClass::Private
        } else {
            HsmKeyClass::Public
        })
        .key_kind(HsmKeyKind::Ecc)
        .ecc_curve(curve.to_hsm())
        .can_derive(!sign)
        // Masked under the partition key, so the key outlives the session.
        .is_session(false);
    builder = if private {
        builder.can_sign(sign)
    } else {
        builder.can_verify(sign)
    };
    if !label.is_empty() {
        builder = builder.label(label);
    }
    Ok(builder.build()?)
}

/// Device props for an imported EC key pair. Both halves carry the label,
/// as the device reports it on both.
pub fn props_pair(
    curve: Curve,
    role: EccRole,
    label: &[u8],
) -> KspResult<(HsmKeyProps, HsmKeyProps)> {
    Ok((
        props(curve, role, true, label)?,
        props(curve, role, false, label)?,
    ))
}

impl EccMaterial {
    /// Generates a key pair in the HSM.
    pub fn generate(
        session: &HsmSession,
        curve: Curve,
        role: EccRole,
        label: &[u8],
    ) -> KspResult<Self> {
        let (private, _public) = HsmKeyManager::generate_key_pair(
            session,
            &mut HsmEccKeyGenAlgo::default(),
            props(curve, role, true, label)?,
            props(curve, role, false, &[])?,
        )?;
        Self::from_private(private)
    }

    /// Rebuilds a key from its masked blob.
    pub fn unmask(session: &HsmSession, masked: &[u8]) -> KspResult<Self> {
        let (private, _public): (HsmEccPrivateKey, HsmEccPublicKey) =
            HsmKeyManager::unmask_key_pair(session, &mut HsmEccKeyUnmaskAlgo::default(), masked)?;
        Self::from_private(private)
    }

    pub fn from_private(private: HsmEccPrivateKey) -> KspResult<Self> {
        let curve = Curve::from_hsm(private.ecc_curve().ok_or(KspError::BadKey)?);
        let role = if private.can_sign() {
            EccRole::Sign
        } else if private.can_derive() {
            EccRole::Derive
        } else {
            return Err(KspError::BadKey);
        };
        let public_der = private.pub_key_der_vec()?;
        let (x, y) = coordinates(curve, &public_der)?;
        Ok(Self {
            curve,
            role,
            private: Some(private),
            public_der,
            x,
            y,
        })
    }

    /// A public-only key from validated coordinates.
    pub fn from_public(curve: Curve, role: EccRole, x: &[u8], y: &[u8]) -> KspResult<Self> {
        let len = curve.coordinate_len();
        if x.len() != len || y.len() != len {
            return Err(KspError::BadKey);
        }
        let key = tsra_crypto::EccPublicKey::from_coordinates(crypto_curve(curve), x, y)
            .map_err(|_| KspError::BadKey)?;
        let der_len = key.to_bytes(None).map_err(|_| KspError::BadKey)?;
        let mut public_der = vec![0u8; der_len];
        key.to_bytes(Some(&mut public_der))
            .map_err(|_| KspError::BadKey)?;
        Ok(Self {
            curve,
            role,
            private: None,
            public_der,
            x: x.to_vec(),
            y: y.to_vec(),
        })
    }

    /// A public-only key from SubjectPublicKeyInfo DER.
    pub fn from_public_der(curve: Curve, role: EccRole, der: &[u8]) -> KspResult<Self> {
        let (x, y) = coordinates(curve, der)?;
        Self::from_public(curve, role, &x, &y)
    }

    pub fn private(&self) -> KspResult<&HsmEccPrivateKey> {
        self.private.as_ref().ok_or(KspError::NotSupported)
    }

    /// The masked blob of the private key.
    pub fn masked(&self) -> KspResult<Vec<u8>> {
        Ok(self.private()?.masked_key_vec()?)
    }

    /// The label stored in the masked key.
    pub fn label(&self) -> Vec<u8> {
        self.private.as_ref().map(|k| k.label()).unwrap_or_default()
    }

    /// Signs a digest in the HSM; returns `r || s`.
    ///
    /// A digest longer than the curve order is cut first: production
    /// firmware signs it whole, which no verifier accepts.
    pub fn sign_hash(&self, hash: &[u8], out: &mut [u8]) -> KspResult<usize> {
        if self.role != EccRole::Sign {
            return Err(KspError::Permission);
        }
        let len = HsmSigner::sign(
            &mut HsmEccSignAlgo::default(),
            self.private()?,
            ecdsa_digest(self.curve, hash),
            Some(out),
        )?;
        Ok(len)
    }

    /// Verifies `r || s` over a digest on the host.
    pub fn verify_hash(&self, hash: &[u8], signature: &[u8]) -> KspResult<bool> {
        if signature.len() != self.curve.signature_len() {
            return Ok(false);
        }
        let key = tsra_crypto::EccPublicKey::from_bytes(&self.public_der)
            .map_err(|_| KspError::BadKey)?;
        tsra_crypto::Verifier::verify(&mut tsra_crypto::EccAlgo::default(), &key, hash, signature)
            .map_err(|_| KspError::BadSignature)
    }

    /// ECDH with `peer`; the shared secret stays in the HSM.
    pub fn agree(
        &self,
        session: &HsmSession,
        peer: &EccMaterial,
    ) -> KspResult<HsmGenericSecretKey> {
        if self.role != EccRole::Derive {
            return Err(KspError::Permission);
        }
        if peer.curve != self.curve {
            return Err(KspError::InvalidParameter);
        }
        let props = HsmKeyPropsBuilder::default()
            .class(HsmKeyClass::Secret)
            .key_kind(HsmKeyKind::SharedSecret)
            .bits(self.curve.bits())
            .can_derive(true)
            .build()?;
        let secret = HsmKeyManager::derive_key(
            session,
            &mut tsra_api::EcdhAlgo::new(&peer.public_der),
            self.private()?,
            props,
        )?;
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_digest_keeps_the_leftmost_order_bits() {
        let digest: Vec<u8> = (0..64).collect();
        assert_eq!(ecdsa_digest(Curve::P256, &digest[..48]), &digest[..32]);
        assert_eq!(ecdsa_digest(Curve::P384, &digest), &digest[..48]);
        assert_eq!(ecdsa_digest(Curve::P521, &digest), &digest[..]);
        assert_eq!(ecdsa_digest(Curve::P256, &digest[..20]), &digest[..20]);
    }
}
