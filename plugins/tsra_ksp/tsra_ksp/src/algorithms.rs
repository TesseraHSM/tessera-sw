// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Algorithm model, CNG name mapping and the capability/FIPS policy.
//!
//! [`Policy`] is the single place that decides which algorithms, chaining
//! modes, KDFs and hash choices the provider offers: per session mode
//! (legacy MBOR or EX/TBOR) and, when the FIPS policy is on, restricted to
//! approved and recommended options. `NCryptEnumAlgorithms`,
//! `NCryptIsAlgSupported`, key creation and every operation consult it.

use tsra_api::HsmEccCurve;
use tsra_api::HsmHashAlgo;

use crate::cng::*;

/// HSM session mode in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMode {
    /// API revision 1.0: MBOR, ID+PIN credentials, device-resident keys.
    Legacy,
    /// API revision 1.1 and later: TBOR security-domain sessions.
    Ex,
}

impl SessionMode {
    /// Name reported through the provider-specific mode property.
    pub fn name(self) -> &'static str {
        match self {
            SessionMode::Legacy => "Legacy",
            SessionMode::Ex => "EX",
        }
    }
}

/// NIST prime curves supported by the HSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub const ALL: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

    pub fn bits(self) -> u32 {
        match self {
            Curve::P256 => 256,
            Curve::P384 => 384,
            Curve::P521 => 521,
        }
    }

    /// Length of one coordinate or scalar in bytes.
    pub fn coordinate_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    /// Length of a raw `r || s` ECDSA signature.
    pub fn signature_len(self) -> usize {
        2 * self.coordinate_len()
    }

    pub fn cng_name(self) -> &'static str {
        match self {
            Curve::P256 => CURVE_P256,
            Curve::P384 => CURVE_P384,
            Curve::P521 => CURVE_P521,
        }
    }

    pub fn from_cng_name(name: &str) -> Option<Self> {
        let is = |a: &str| name.eq_ignore_ascii_case(a);
        if is(CURVE_P256) || is(CURVE_SECP256R1) {
            Some(Curve::P256)
        } else if is(CURVE_P384) || is(CURVE_SECP384R1) {
            Some(Curve::P384)
        } else if is(CURVE_P521) || is(CURVE_SECP521R1) {
            Some(Curve::P521)
        } else {
            None
        }
    }

    pub fn from_bits(bits: u32) -> Option<Self> {
        Curve::ALL.into_iter().find(|c| c.bits() == bits)
    }

    pub fn to_hsm(self) -> HsmEccCurve {
        match self {
            Curve::P256 => HsmEccCurve::P256,
            Curve::P384 => HsmEccCurve::P384,
            Curve::P521 => HsmEccCurve::P521,
        }
    }

    pub fn from_hsm(curve: HsmEccCurve) -> Self {
        match curve {
            HsmEccCurve::P256 => Curve::P256,
            HsmEccCurve::P384 => Curve::P384,
            HsmEccCurve::P521 => Curve::P521,
        }
    }
}

/// Hash functions accepted for signatures, OAEP and KDFs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn parse(name: &str) -> Option<Self> {
        let is = |a: &str| name.eq_ignore_ascii_case(a);
        if is(ALG_SHA1) {
            Some(HashAlg::Sha1)
        } else if is(ALG_SHA256) {
            Some(HashAlg::Sha256)
        } else if is(ALG_SHA384) {
            Some(HashAlg::Sha384)
        } else if is(ALG_SHA512) {
            Some(HashAlg::Sha512)
        } else {
            None
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    /// The hash whose digests are `len` bytes long.
    pub fn from_digest_len(len: usize) -> Option<Self> {
        [
            HashAlg::Sha1,
            HashAlg::Sha256,
            HashAlg::Sha384,
            HashAlg::Sha512,
        ]
        .into_iter()
        .find(|h| h.digest_len() == len)
    }

    pub fn to_hsm(self) -> HsmHashAlgo {
        match self {
            HashAlg::Sha1 => HsmHashAlgo::Sha1,
            HashAlg::Sha256 => HsmHashAlgo::Sha256,
            HashAlg::Sha384 => HsmHashAlgo::Sha384,
            HashAlg::Sha512 => HsmHashAlgo::Sha512,
        }
    }
}

/// HMAC key flavours.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HmacHash {
    Sha256,
    Sha384,
    Sha512,
}

impl HmacHash {
    pub fn hash(self) -> HashAlg {
        match self {
            HmacHash::Sha256 => HashAlg::Sha256,
            HmacHash::Sha384 => HashAlg::Sha384,
            HmacHash::Sha512 => HashAlg::Sha512,
        }
    }

    /// HMAC output (tag) length in bytes.
    pub fn tag_len(self) -> usize {
        self.hash().digest_len()
    }
}

/// ML-DSA parameter sets (FIPS 204).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaSet {
    pub const ALL: [MlDsaSet; 3] = [MlDsaSet::MlDsa44, MlDsaSet::MlDsa65, MlDsaSet::MlDsa87];

    pub fn name(self) -> &'static str {
        match self {
            MlDsaSet::MlDsa44 => PARAM_SET_ML_DSA_44,
            MlDsaSet::MlDsa65 => PARAM_SET_ML_DSA_65,
            MlDsaSet::MlDsa87 => PARAM_SET_ML_DSA_87,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        MlDsaSet::ALL.into_iter().find(|s| s.name() == name)
    }

    pub fn public_key_len(self) -> usize {
        match self {
            MlDsaSet::MlDsa44 => 1312,
            MlDsaSet::MlDsa65 => 1952,
            MlDsaSet::MlDsa87 => 2592,
        }
    }

    pub fn signature_len(self) -> usize {
        match self {
            MlDsaSet::MlDsa44 => 2420,
            MlDsaSet::MlDsa65 => 3309,
            MlDsaSet::MlDsa87 => 4627,
        }
    }

    pub fn from_public_key_len(len: usize) -> Option<Self> {
        MlDsaSet::ALL
            .into_iter()
            .find(|s| s.public_key_len() == len)
    }

    /// Security category, reported as the key length in bits.
    pub fn strength_bits(self) -> u32 {
        match self {
            MlDsaSet::MlDsa44 => 128,
            MlDsaSet::MlDsa65 => 192,
            MlDsaSet::MlDsa87 => 256,
        }
    }
}

/// ML-KEM parameter sets (FIPS 203).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlKemSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl MlKemSet {
    pub const ALL: [MlKemSet; 3] = [MlKemSet::MlKem512, MlKemSet::MlKem768, MlKemSet::MlKem1024];

    pub fn name(self) -> &'static str {
        match self {
            MlKemSet::MlKem512 => PARAM_SET_ML_KEM_512,
            MlKemSet::MlKem768 => PARAM_SET_ML_KEM_768,
            MlKemSet::MlKem1024 => PARAM_SET_ML_KEM_1024,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        MlKemSet::ALL.into_iter().find(|s| s.name() == name)
    }

    pub fn public_key_len(self) -> usize {
        match self {
            MlKemSet::MlKem512 => 800,
            MlKemSet::MlKem768 => 1184,
            MlKemSet::MlKem1024 => 1568,
        }
    }

    pub fn ciphertext_len(self) -> usize {
        match self {
            MlKemSet::MlKem512 => 768,
            MlKemSet::MlKem768 => 1088,
            MlKemSet::MlKem1024 => 1568,
        }
    }

    pub fn from_public_key_len(len: usize) -> Option<Self> {
        MlKemSet::ALL
            .into_iter()
            .find(|s| s.public_key_len() == len)
    }

    pub fn strength_bits(self) -> u32 {
        match self {
            MlKemSet::MlKem512 => 128,
            MlKemSet::MlKem768 => 192,
            MlKemSet::MlKem1024 => 256,
        }
    }
}

/// Key algorithms the provider can create, import or open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Rsa,
    /// ECDSA; `None` is the generic `ECDSA` identifier (curve by property).
    Ecdsa(Option<Curve>),
    /// ECDH; `None` is the generic `ECDH` identifier (curve by property).
    Ecdh(Option<Curve>),
    Aes,
    XtsAes,
    Hmac(HmacHash),
    MlDsa,
    MlKem,
    /// A key-derivation key: an ML-KEM shared secret imported for
    /// `NCryptKeyDerivation`. Not in [`Algorithm::ALL`]: such keys are
    /// neither created nor enumerated.
    Kdf(Kdf),
}

impl Algorithm {
    /// Every algorithm identifier the provider knows, in enumeration order.
    pub const ALL: [Algorithm; 16] = [
        Algorithm::Rsa,
        Algorithm::Ecdsa(None),
        Algorithm::Ecdsa(Some(Curve::P256)),
        Algorithm::Ecdsa(Some(Curve::P384)),
        Algorithm::Ecdsa(Some(Curve::P521)),
        Algorithm::Ecdh(None),
        Algorithm::Ecdh(Some(Curve::P256)),
        Algorithm::Ecdh(Some(Curve::P384)),
        Algorithm::Ecdh(Some(Curve::P521)),
        Algorithm::Aes,
        Algorithm::XtsAes,
        Algorithm::Hmac(HmacHash::Sha256),
        Algorithm::Hmac(HmacHash::Sha384),
        Algorithm::Hmac(HmacHash::Sha512),
        Algorithm::MlDsa,
        Algorithm::MlKem,
    ];

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.name().eq_ignore_ascii_case(name))
    }

    /// As [`Algorithm::parse`], also naming key-derivation keys, which
    /// masked key blobs may hold.
    pub fn parse_key(name: &str) -> Option<Self> {
        Self::parse(name).or_else(|| Kdf::parse(name).map(Algorithm::Kdf))
    }

    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Rsa => ALG_RSA,
            Algorithm::Ecdsa(None) => ALG_ECDSA,
            Algorithm::Ecdsa(Some(Curve::P256)) => ALG_ECDSA_P256,
            Algorithm::Ecdsa(Some(Curve::P384)) => ALG_ECDSA_P384,
            Algorithm::Ecdsa(Some(Curve::P521)) => ALG_ECDSA_P521,
            Algorithm::Ecdh(None) => ALG_ECDH,
            Algorithm::Ecdh(Some(Curve::P256)) => ALG_ECDH_P256,
            Algorithm::Ecdh(Some(Curve::P384)) => ALG_ECDH_P384,
            Algorithm::Ecdh(Some(Curve::P521)) => ALG_ECDH_P521,
            Algorithm::Aes => ALG_AES,
            Algorithm::XtsAes => ALG_XTS_AES,
            Algorithm::Hmac(HmacHash::Sha256) => ALG_HMAC_SHA256,
            Algorithm::Hmac(HmacHash::Sha384) => ALG_HMAC_SHA384,
            Algorithm::Hmac(HmacHash::Sha512) => ALG_HMAC_SHA512,
            Algorithm::MlDsa => ALG_ML_DSA,
            Algorithm::MlKem => ALG_ML_KEM,
            Algorithm::Kdf(kdf) => kdf.name(),
        }
    }

    pub fn group(self) -> &'static str {
        match self {
            Algorithm::Rsa => GROUP_RSA,
            Algorithm::Ecdsa(_) => GROUP_ECDSA,
            Algorithm::Ecdh(_) => GROUP_ECDH,
            Algorithm::Aes | Algorithm::XtsAes => GROUP_AES,
            Algorithm::Hmac(_) => GROUP_HMAC,
            Algorithm::MlDsa => GROUP_ML_DSA,
            Algorithm::MlKem => GROUP_ML_KEM,
            Algorithm::Kdf(_) => GROUP_KEY_DERIVATION,
        }
    }

    /// `NCRYPT_*_INTERFACE` class reported by `NCryptEnumAlgorithms`.
    pub fn class(self) -> u32 {
        match self {
            Algorithm::Rsa => ASYMMETRIC_ENCRYPTION_INTERFACE,
            Algorithm::Ecdsa(_) | Algorithm::Hmac(_) | Algorithm::MlDsa => SIGNATURE_INTERFACE,
            Algorithm::Ecdh(_) => SECRET_AGREEMENT_INTERFACE,
            Algorithm::Aes | Algorithm::XtsAes => CIPHER_INTERFACE,
            Algorithm::MlKem => KEY_ENCAPSULATION_INTERFACE,
            Algorithm::Kdf(_) => KEY_DERIVATION_INTERFACE,
        }
    }

    /// `NCRYPT_*_OPERATION` bits the algorithm serves.
    pub fn operations(self) -> u32 {
        match self {
            Algorithm::Rsa => OP_ASYMMETRIC_ENCRYPTION | OP_SIGNATURE,
            Algorithm::Ecdsa(_) | Algorithm::Hmac(_) | Algorithm::MlDsa => OP_SIGNATURE,
            Algorithm::Ecdh(_) => OP_SECRET_AGREEMENT,
            Algorithm::Aes | Algorithm::XtsAes => OP_CIPHER,
            Algorithm::MlKem => OP_KEY_ENCAPSULATION,
            Algorithm::Kdf(_) => OP_KEY_DERIVATION,
        }
    }

    /// The curve fixed by the identifier, if any.
    pub fn fixed_curve(self) -> Option<Curve> {
        match self {
            Algorithm::Ecdsa(curve) | Algorithm::Ecdh(curve) => curve,
            _ => None,
        }
    }

    pub fn is_ecc(self) -> bool {
        matches!(self, Algorithm::Ecdsa(_) | Algorithm::Ecdh(_))
    }

    pub fn is_asymmetric(self) -> bool {
        matches!(
            self,
            Algorithm::Rsa
                | Algorithm::Ecdsa(_)
                | Algorithm::Ecdh(_)
                | Algorithm::MlDsa
                | Algorithm::MlKem
        )
    }
}

/// Symmetric chaining modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainingMode {
    Cbc,
    Ecb,
    Cfb,
    Ctr,
    Ofb,
    Gcm,
}

impl ChainingMode {
    pub const ALL: [ChainingMode; 6] = [
        ChainingMode::Cbc,
        ChainingMode::Ecb,
        ChainingMode::Cfb,
        ChainingMode::Ctr,
        ChainingMode::Ofb,
        ChainingMode::Gcm,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ChainingMode::Cbc => CHAIN_MODE_CBC,
            ChainingMode::Ecb => CHAIN_MODE_ECB,
            ChainingMode::Cfb => CHAIN_MODE_CFB,
            ChainingMode::Ctr => CHAIN_MODE_CTR,
            ChainingMode::Ofb => CHAIN_MODE_OFB,
            ChainingMode::Gcm => CHAIN_MODE_GCM,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        ChainingMode::ALL.into_iter().find(|m| m.name() == name)
    }

    /// Block-aligned modes, where `BCRYPT_BLOCK_PADDING` may apply.
    pub fn is_block_mode(self) -> bool {
        matches!(self, ChainingMode::Cbc | ChainingMode::Ecb)
    }
}

/// Key-derivation functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kdf {
    Hkdf,
    Sp800108CtrHmac,
}

impl Kdf {
    pub fn name(self) -> &'static str {
        match self {
            Kdf::Hkdf => KDF_NAME_HKDF,
            Kdf::Sp800108CtrHmac => KDF_NAME_SP800108,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Kdf::Hkdf, Kdf::Sp800108CtrHmac]
            .into_iter()
            .find(|k| k.name().eq_ignore_ascii_case(name))
    }
}

/// What the provider offers in the current mode and policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mode: SessionMode,
    pub fips: bool,
}

/// Minimum RSA modulus accepted for import.
pub const MIN_RSA_BITS: u32 = 2048;
/// Maximum RSA modulus the HSM handles.
pub const MAX_RSA_BITS: u32 = 4096;

impl Policy {
    /// Whether keys of `alg` can be used (opened, imported or derived).
    pub fn supports(&self, alg: Algorithm) -> bool {
        match alg {
            Algorithm::Rsa
            | Algorithm::Ecdsa(_)
            | Algorithm::Ecdh(_)
            | Algorithm::Aes
            | Algorithm::Hmac(_) => true,
            // AES-XTS keys are legacy-only in the SDK.
            Algorithm::XtsAes => self.mode == SessionMode::Legacy,
            // Post-quantum commands exist on TBOR (EX) sessions only.
            Algorithm::MlDsa | Algorithm::MlKem => self.mode == SessionMode::Ex,
            // Key-derivation keys hold ML-KEM shared secrets: byte strings,
            // so the ECDH byte order the FIPS policy checks does not arise.
            Algorithm::Kdf(kdf) => self.mode == SessionMode::Ex && self.supports_kdf(kdf, || true),
        }
    }

    /// Whether `NCryptCreatePersistedKey` can generate keys of `alg`.
    pub fn can_generate(&self, alg: Algorithm) -> bool {
        match alg {
            // The HSM cannot generate RSA keys; they enter by import.
            // Key-derivation keys come only from key encapsulation.
            Algorithm::Rsa | Algorithm::Kdf(_) => false,
            // MBOR has no HMAC key generation; legacy HMAC keys are derived.
            Algorithm::Hmac(_) => self.mode == SessionMode::Ex,
            other => self.supports(other),
        }
    }

    /// Whether `NCryptImportKey` can bring private or secret keys of `alg`
    /// into the HSM.
    pub fn can_import(&self, alg: Algorithm) -> bool {
        match alg {
            // The SDK unwraps HMAC keys on TBOR (EX) sessions only.
            Algorithm::Hmac(_) => self.mode == SessionMode::Ex,
            // Post-quantum private keys and plaintext secrets are not
            // importable.
            Algorithm::MlDsa | Algorithm::MlKem | Algorithm::Kdf(_) => false,
            other => self.supports(other),
        }
    }

    pub fn supports_chaining(&self, mode: ChainingMode) -> bool {
        match mode {
            ChainingMode::Cbc => true,
            // AES-GCM keys are legacy-only in the SDK.
            ChainingMode::Gcm => self.mode == SessionMode::Legacy,
            // ECB is approved but discouraged; the FIPS policy blocks it.
            ChainingMode::Ecb => self.mode == SessionMode::Ex && !self.fips,
            // Modes other than CBC travel only in TBOR `AesEncryptDecrypt`.
            ChainingMode::Cfb | ChainingMode::Ctr | ChainingMode::Ofb => {
                self.mode == SessionMode::Ex
            }
        }
    }

    /// Whether `kdf` is offered. Under the FIPS policy, SP 800-56C requires
    /// the KDF to read the big-endian Z of SP 800-56A; `standard_z` reports
    /// whether the HSM's `kdf` does, and is consulted only then, as finding
    /// out probes the device.
    pub fn supports_kdf(&self, kdf: Kdf, standard_z: impl FnOnce() -> bool) -> bool {
        let offered = match kdf {
            Kdf::Hkdf => true,
            Kdf::Sp800108CtrHmac => self.mode == SessionMode::Legacy,
        };
        offered && (!self.fips || standard_z())
    }

    /// Whether a signature over a `hash` digest may be produced.
    pub fn allows_signing_hash(&self, hash: HashAlg) -> bool {
        !(self.fips && hash == HashAlg::Sha1)
    }

    /// Whether an ECDSA signature over a `hash` digest may be produced:
    /// TBOR (EX) ECDSA signs SHA-2 digests only.
    pub fn allows_ecdsa_hash(&self, hash: HashAlg) -> bool {
        self.allows_signing_hash(hash) && !(self.mode == SessionMode::Ex && hash == HashAlg::Sha1)
    }

    /// Whether an RSA-PSS salt of `salt` bytes may be used with `hash`.
    /// FIPS 186-5 bounds the salt by the hash length.
    pub fn allows_pss_salt(&self, hash: HashAlg, salt: usize) -> bool {
        !self.fips || salt <= hash.digest_len()
    }

    /// Whether RSA PKCS#1 v1.5 decryption is offered.
    pub fn allows_rsa_pkcs1_decrypt(&self) -> bool {
        !self.fips
    }

    /// The algorithms to report for an `NCryptEnumAlgorithms` mask.
    pub fn enumerate(&self, operations: u32) -> Vec<Algorithm> {
        let mut out: Vec<Algorithm> = Vec::new();
        for alg in Algorithm::ALL {
            if self.supports(alg) && alg.operations() & operations != 0 && !out.contains(&alg) {
                out.push(alg);
            }
        }
        out
    }

    /// KDFs to report for an `NCryptEnumAlgorithms` mask; `standard_z`
    /// reports whether the HSM's KDF reads the standard Z.
    pub fn enumerate_kdfs(&self, operations: u32, standard_z: impl Fn(Kdf) -> bool) -> Vec<Kdf> {
        if operations & OP_KEY_DERIVATION == 0 {
            return Vec::new();
        }
        [Kdf::Hkdf, Kdf::Sp800108CtrHmac]
            .into_iter()
            .filter(|k| self.supports_kdf(*k, || standard_z(*k)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY: Policy = Policy {
        mode: SessionMode::Legacy,
        fips: false,
    };
    const EX: Policy = Policy {
        mode: SessionMode::Ex,
        fips: false,
    };

    #[test]
    fn names_round_trip_case_insensitively() {
        for alg in Algorithm::ALL {
            assert_eq!(Algorithm::parse(alg.name()), Some(alg));
            assert_eq!(Algorithm::parse(&alg.name().to_lowercase()), Some(alg));
        }
        assert_eq!(Algorithm::parse("DSA"), None);
        assert_eq!(Algorithm::parse(""), None);
    }

    #[test]
    fn curves_parse_both_naming_styles() {
        assert_eq!(Curve::from_cng_name("nistP384"), Some(Curve::P384));
        assert_eq!(Curve::from_cng_name("secP521r1"), Some(Curve::P521));
        assert_eq!(Curve::from_cng_name("curve25519"), None);
        assert_eq!(Curve::P521.signature_len(), 132);
    }

    #[test]
    fn modes_gate_algorithms() {
        assert!(LEGACY.supports(Algorithm::XtsAes));
        assert!(!EX.supports(Algorithm::XtsAes));
        assert!(EX.supports(Algorithm::MlDsa) && EX.supports(Algorithm::MlKem));
        assert!(!LEGACY.supports(Algorithm::MlKem));
        assert!(LEGACY.supports_chaining(ChainingMode::Gcm));
        assert!(!EX.supports_chaining(ChainingMode::Gcm));
        assert!(
            !LEGACY.supports_chaining(ChainingMode::Ctr),
            "non-CBC modes are TBOR-only"
        );
        assert!(EX.supports_chaining(ChainingMode::Ofb));
        assert!(!EX.supports_kdf(Kdf::Sp800108CtrHmac, || true));
        let hmac = Algorithm::Hmac(HmacHash::Sha256);
        assert!(LEGACY.supports(hmac) && !LEGACY.can_generate(hmac));
        assert!(EX.can_generate(hmac));
        assert!(!LEGACY.can_generate(Algorithm::Rsa) && !EX.can_generate(Algorithm::Rsa));
        assert!(LEGACY.can_generate(Algorithm::Ecdsa(None)));
    }

    #[test]
    fn kdf_keys_are_ex_only_and_never_created() {
        let hkdf = Algorithm::Kdf(Kdf::Hkdf);
        assert_eq!(Algorithm::parse("HKDF"), None, "not a creatable algorithm");
        assert_eq!(Algorithm::parse_key("hkdf"), Some(hkdf));
        assert_eq!(Algorithm::parse_key(ALG_ML_KEM), Some(Algorithm::MlKem));
        let fips = Policy {
            mode: SessionMode::Ex,
            fips: true,
        };
        assert!(EX.supports(hkdf) && fips.supports(hkdf));
        assert!(!LEGACY.supports(hkdf));
        assert!(!EX.supports(Algorithm::Kdf(Kdf::Sp800108CtrHmac)));
        assert!(!EX.can_generate(hkdf) && !EX.can_import(hkdf));
        assert!(!Algorithm::ALL.contains(&hkdf));
    }

    #[test]
    fn fips_policy_blocks_discouraged_options() {
        let fips = Policy {
            mode: SessionMode::Ex,
            fips: true,
        };
        assert!(!fips.supports_chaining(ChainingMode::Ecb));
        assert!(EX.supports_chaining(ChainingMode::Ecb));
        assert!(!fips.allows_signing_hash(HashAlg::Sha1));
        assert!(fips.allows_signing_hash(HashAlg::Sha256));
        assert!(LEGACY.allows_ecdsa_hash(HashAlg::Sha1));
        assert!(
            !EX.allows_ecdsa_hash(HashAlg::Sha1),
            "TBOR ECDSA takes SHA-2"
        );
        assert!(fips.allows_ecdsa_hash(HashAlg::Sha384));
        assert_eq!(HashAlg::from_digest_len(48), Some(HashAlg::Sha384));
        assert_eq!(HashAlg::from_digest_len(28), None, "the HSM has no SHA-224");
        assert!(!fips.allows_rsa_pkcs1_decrypt());
        assert!(LEGACY.allows_rsa_pkcs1_decrypt());
        assert!(!fips.allows_pss_salt(HashAlg::Sha256, 33));
        assert!(fips.allows_pss_salt(HashAlg::Sha256, 32));
        assert!(EX.allows_pss_salt(HashAlg::Sha256, 33));
        assert!(
            !fips.supports_kdf(Kdf::Hkdf, || false),
            "KDF input is not SP 800-56A Z"
        );
        assert!(fips.enumerate_kdfs(OP_KEY_DERIVATION, |_| false).is_empty());
        assert!(fips.supports_kdf(Kdf::Hkdf, || true));
        assert_eq!(
            fips.enumerate_kdfs(OP_KEY_DERIVATION, |_| true),
            vec![Kdf::Hkdf]
        );
        let legacy_fips = Policy {
            mode: SessionMode::Legacy,
            fips: true,
        };
        assert_eq!(
            legacy_fips.enumerate_kdfs(OP_KEY_DERIVATION, |kdf| kdf == Kdf::Hkdf),
            vec![Kdf::Hkdf],
            "SP 800-108 over an HKDF-derived key is not offered"
        );
        let unprobed = || panic!("only the FIPS policy probes the KDF input");
        assert!(EX.supports_kdf(Kdf::Hkdf, unprobed));
        assert_eq!(
            LEGACY
                .enumerate_kdfs(OP_KEY_DERIVATION, |_| unprobed())
                .len(),
            2
        );
    }

    #[test]
    fn enumeration_filters_by_operation_and_mode() {
        let sig = EX.enumerate(OP_SIGNATURE);
        assert!(sig.contains(&Algorithm::MlDsa));
        assert!(sig.contains(&Algorithm::Rsa));
        assert!(!sig.contains(&Algorithm::Aes));
        let kem = EX.enumerate(OP_KEY_ENCAPSULATION);
        assert_eq!(kem, vec![Algorithm::MlKem]);
        assert!(LEGACY.enumerate(OP_KEY_ENCAPSULATION).is_empty());
        let all = LEGACY.enumerate(OP_ALL);
        let unique: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(unique.len(), all.len(), "no duplicates");
        assert_eq!(
            EX.enumerate_kdfs(OP_KEY_DERIVATION, |_| true),
            vec![Kdf::Hkdf]
        );
    }

    #[test]
    fn pq_parameter_tables_are_consistent() {
        for set in MlDsaSet::ALL {
            assert_eq!(MlDsaSet::parse(set.name()), Some(set));
            assert_eq!(
                MlDsaSet::from_public_key_len(set.public_key_len()),
                Some(set)
            );
        }
        for set in MlKemSet::ALL {
            assert_eq!(MlKemSet::parse(set.name()), Some(set));
            assert_eq!(
                MlKemSet::from_public_key_len(set.public_key_len()),
                Some(set)
            );
        }
    }
}
