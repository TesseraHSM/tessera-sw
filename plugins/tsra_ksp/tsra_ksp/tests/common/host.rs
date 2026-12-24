// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host reference keys, used as oracles independent of the provider under
//! test: Windows CNG directly through BCrypt, and through `tsra_crypto`.

#![allow(dead_code, unsafe_code)]

use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;
use tsra_crypto::KeyGenerationOp;
use windows::Win32::Security::Cryptography::*;
use windows::core::PCWSTR;

pub fn hash_algo(name: &str) -> tsra_crypto::HashAlgo {
    match name {
        "SHA1" => tsra_crypto::HashAlgo::sha1(),
        "SHA256" => tsra_crypto::HashAlgo::sha256(),
        "SHA384" => tsra_crypto::HashAlgo::sha384(),
        "SHA512" => tsra_crypto::HashAlgo::sha512(),
        _ => panic!("hash {name}"),
    }
}

/// A BCrypt key handle, destroyed on drop.
struct BKey(BCRYPT_KEY_HANDLE);

impl Drop for BKey {
    fn drop(&mut self) {
        // SAFETY: the handle came from BCrypt and is destroyed once.
        let _ = unsafe { BCryptDestroyKey(self.0) };
    }
}

impl BKey {
    fn export(&self, blob_type: PCWSTR) -> Vec<u8> {
        let mut len = 0u32;
        // SAFETY: valid handle and out-pointer; a size query first.
        unsafe { BCryptExportKey(self.0, None, blob_type, None, &mut len, 0) }
            .ok()
            .expect("export size");
        let mut out = vec![0u8; len as usize];
        // SAFETY: as above, with a buffer of the reported size.
        unsafe { BCryptExportKey(self.0, None, blob_type, Some(&mut out), &mut len, 0) }
            .ok()
            .expect("export");
        out.truncate(len as usize);
        out
    }

    fn import(alg: BCRYPT_ALG_HANDLE, blob_type: PCWSTR, blob: &[u8]) -> Self {
        let mut h = BCRYPT_KEY_HANDLE::default();
        // SAFETY: valid algorithm pseudo-handle, blob and out-pointer.
        unsafe { BCryptImportKeyPair(alg, None, blob_type, &mut h, blob, 0) }
            .ok()
            .expect("import");
        Self(h)
    }
}

/// A BCrypt algorithm provider, closed on drop.
struct BAlg(BCRYPT_ALG_HANDLE);

impl Drop for BAlg {
    fn drop(&mut self) {
        // SAFETY: the handle came from BCryptOpenAlgorithmProvider.
        let _ = unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

impl BAlg {
    fn open(name: PCWSTR) -> Self {
        let mut h = BCRYPT_ALG_HANDLE::default();
        // SAFETY: valid out-pointer and NUL-terminated names.
        unsafe {
            BCryptOpenAlgorithmProvider(
                &mut h,
                name,
                MS_PRIMITIVE_PROVIDER,
                BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
            )
        }
        .ok()
        .expect("algorithm provider");
        Self(h)
    }
}

/// `BCRYPT_PQDSA_PADDING_INFO` (SDK 10.0.28000 `bcrypt.h`).
#[repr(C)]
struct PqdsaPaddingInfo {
    ctx: *const u8,
    ctx_len: u32,
    prehash: PCWSTR,
}

/// Whether CNG accepts an ML-DSA `signature` under a `PQDSAPUBLICBLOB`: as
/// pure ML-DSA over `data` under `ctx`, as HashML-DSA when `prehash` names
/// the hash `data` is a digest of, or with `data` as the external `μ`.
pub fn mldsa_verify(
    public_blob: &[u8],
    ctx: &[u8],
    prehash: Option<&str>,
    external_mu: bool,
    data: &[u8],
    signature: &[u8],
) -> bool {
    let alg = BAlg::open(windows::core::w!("ML-DSA"));
    let key = BKey::import(alg.0, windows::core::w!("PQDSAPUBLICBLOB"), public_blob);
    let prehash = prehash.map(super::w);
    let info = PqdsaPaddingInfo {
        ctx: ctx.as_ptr(),
        ctx_len: ctx.len() as u32,
        prehash: prehash
            .as_ref()
            .map_or(PCWSTR::null(), |p| PCWSTR(p.as_ptr())),
    };
    let (padding, flags) = if external_mu {
        (None, BCRYPT_FLAGS(0x40))
    } else {
        (
            Some(std::ptr::from_ref(&info).cast::<std::ffi::c_void>()),
            BCRYPT_FLAGS(0x20),
        )
    };
    // SAFETY: the key handle, padding structure and buffers outlive the call.
    unsafe { BCryptVerifySignature(key.0, padding, data, signature, flags) }.is_ok()
}

/// The `MLKEMPUBLICBLOB` CNG encodes for a fresh BCrypt ML-KEM key of `set`.
pub fn bcrypt_mlkem_public_blob(set: &str) -> Vec<u8> {
    let alg = BAlg::open(windows::core::w!("ML-KEM"));
    let mut h = BCRYPT_KEY_HANDLE::default();
    // SAFETY: valid algorithm handle and out-pointer.
    unsafe { BCryptGenerateKeyPair(alg.0, &mut h, 0, 0) }
        .ok()
        .expect("generate");
    let key = BKey(h);
    // SAFETY: valid key handle and NUL-terminated UTF-16 property value.
    unsafe {
        BCryptSetProperty(
            BCRYPT_HANDLE(key.0.0),
            windows::core::w!("ParameterSetName"),
            &super::wbytes(set),
            0,
        )
    }
    .ok()
    .expect("parameter set");
    // SAFETY: valid key handle.
    unsafe { BCryptFinalizeKeyPair(key.0, 0) }
        .ok()
        .expect("finalize");
    key.export(windows::core::w!("MLKEMPUBLICBLOB"))
}

/// CNG's own encoding of the ML-KEM key in an `MLKEMPUBLICBLOB`: the blob
/// imported into BCrypt and exported again.
pub fn bcrypt_mlkem_reencode(blob: &[u8]) -> Vec<u8> {
    let alg = BAlg::open(windows::core::w!("ML-KEM"));
    BKey::import(alg.0, windows::core::w!("MLKEMPUBLICBLOB"), blob)
        .export(windows::core::w!("MLKEMPUBLICBLOB"))
}

fn mlkem_variant(set: &str) -> tsra_crypto::MlKemVariant {
    match set {
        "512" => tsra_crypto::MlKemVariant::MlKem512,
        "768" => tsra_crypto::MlKemVariant::MlKem768,
        _ => tsra_crypto::MlKemVariant::MlKem1024,
    }
}

/// Host ML-KEM encapsulation to an encoded public key: CNG, through
/// `tsra_crypto`, which binds the KEM functions the `windows` crate lacks.
/// Returns the ciphertext and the shared secret.
pub fn mlkem_encapsulate(public: &[u8], ciphertext_len: usize) -> (Vec<u8>, Vec<u8>) {
    use tsra_crypto::EncapsulateOp;
    let key = tsra_crypto::MlKemPublicKey::from_bytes(public).expect("host import");
    let mut ciphertext = vec![0u8; ciphertext_len];
    let mut secret = vec![0u8; 32];
    tsra_crypto::MlKemAlgo::new()
        .encapsulate(&key, Some(&mut ciphertext), Some(&mut secret))
        .expect("host encapsulate");
    (ciphertext, secret)
}

/// An ML-KEM key on the host.
pub struct HostMlKem {
    key: tsra_crypto::MlKemPrivateKey,
    /// The FIPS 203 encoded public key.
    pub public: Vec<u8>,
}

impl HostMlKem {
    pub fn generate(set: &str) -> Self {
        use tsra_crypto::PrivateKey;
        let mut seed = [0u8; 64];
        tsra_crypto::Rng::rand_bytes(&mut seed).expect("seed");
        let key =
            tsra_crypto::MlKemPrivateKey::from_seed(mlkem_variant(set), &seed).expect("host key");
        let public_key = key.public_key().expect("public key");
        let mut public = vec![0u8; public_key.to_bytes(None).expect("public length")];
        public_key.to_bytes(Some(&mut public)).expect("export");
        Self { key, public }
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Vec<u8> {
        use tsra_crypto::DecapsulateOp;
        let mut secret = vec![0u8; 32];
        tsra_crypto::MlKemAlgo::new()
            .decapsulate(&self.key, ciphertext, Some(&mut secret))
            .expect("host decapsulate");
        secret
    }
}

/// An RSA key generated on the host.
pub struct HostRsa {
    pub key: tsra_crypto::RsaPrivateKey,
    pub public: tsra_crypto::RsaPublicKey,
}

impl HostRsa {
    pub fn generate(bits: u32) -> Self {
        let key = tsra_crypto::RsaPrivateKey::generate(bits as usize / 8).expect("generate RSA");
        let public = tsra_crypto::PrivateKey::public_key(&key).expect("public key");
        Self { key, public }
    }

    /// PKCS#8 DER.
    pub fn pkcs8(&self) -> Vec<u8> {
        self.key.to_vec().expect("PKCS#8")
    }

    /// `RSAPRIVATEBLOB`.
    pub fn private_blob(&self) -> Vec<u8> {
        self.key.to_bcrypt_blob().expect("private blob")
    }

    /// `RSAFULLPRIVATEBLOB` and `RSAPUBLICBLOB`, as BCrypt exports them.
    pub fn bcrypt_blobs(&self) -> (Vec<u8>, Vec<u8>) {
        let key = BKey::import(
            BCRYPT_RSA_ALG_HANDLE,
            BCRYPT_RSAPRIVATE_BLOB,
            &self.private_blob(),
        );
        (
            key.export(BCRYPT_RSAFULLPRIVATE_BLOB),
            key.export(BCRYPT_RSAPUBLIC_BLOB),
        )
    }

    fn sign_algo(pss_salt: Option<usize>, hash: &str) -> tsra_crypto::RsaSignAlgo {
        match pss_salt {
            Some(salt) => tsra_crypto::RsaSignAlgo::with_pss_padding(hash_algo(hash), salt),
            None => tsra_crypto::RsaSignAlgo::with_pkcs1_padding(hash_algo(hash)),
        }
    }

    pub fn sign(&self, pss_salt: Option<usize>, hash: &str, digest: &[u8]) -> Vec<u8> {
        tsra_crypto::Signer::sign_vec(&mut Self::sign_algo(pss_salt, hash), &self.key, digest)
            .expect("host sign")
    }

    pub fn verify(&self, pss_salt: Option<usize>, hash: &str, digest: &[u8], sig: &[u8]) -> bool {
        tsra_crypto::Verifier::verify(
            &mut Self::sign_algo(pss_salt, hash),
            &self.public,
            digest,
            sig,
        )
        .unwrap_or(false)
    }

    fn enc_algo<'a>(oaep: Option<(&str, &'a [u8])>) -> tsra_crypto::RsaEncryptAlgo<'a> {
        match oaep {
            Some((hash, label)) => tsra_crypto::RsaEncryptAlgo::with_oaep_padding(
                hash_algo(hash),
                (!label.is_empty()).then_some(label),
            ),
            None => tsra_crypto::RsaEncryptAlgo::with_pkcs1_padding(),
        }
    }

    pub fn encrypt(&self, oaep: Option<(&str, &[u8])>, data: &[u8]) -> Vec<u8> {
        tsra_crypto::Encrypter::encrypt_vec(&mut Self::enc_algo(oaep), &self.public, data)
            .expect("host encrypt")
    }

    pub fn decrypt(&self, oaep: Option<(&str, &[u8])>, data: &[u8]) -> Vec<u8> {
        tsra_crypto::Decrypter::decrypt_vec(&mut Self::enc_algo(oaep), &self.key, data)
            .expect("host decrypt")
    }
}

/// An ECDSA key generated by BCrypt.
pub struct HostEcc {
    key: BKey,
    /// `ECCPRIVATEBLOB`.
    pub private_blob: Vec<u8>,
    /// `ECCPUBLICBLOB`.
    pub public_blob: Vec<u8>,
}

impl HostEcc {
    pub fn generate(bits: u32) -> Self {
        let alg = match bits {
            256 => BCRYPT_ECDSA_P256_ALG_HANDLE,
            384 => BCRYPT_ECDSA_P384_ALG_HANDLE,
            _ => BCRYPT_ECDSA_P521_ALG_HANDLE,
        };
        let mut h = BCRYPT_KEY_HANDLE::default();
        // SAFETY: valid pseudo-handle and out-pointer.
        unsafe { BCryptGenerateKeyPair(alg, &mut h, bits, 0) }
            .ok()
            .expect("generate");
        let key = BKey(h);
        // SAFETY: a freshly generated key handle.
        unsafe { BCryptFinalizeKeyPair(key.0, 0) }
            .ok()
            .expect("finalize");
        Self {
            private_blob: key.export(BCRYPT_ECCPRIVATE_BLOB),
            public_blob: key.export(BCRYPT_ECCPUBLIC_BLOB),
            key,
        }
    }

    /// Verifies an IEEE P1363 (r || s) signature with BCrypt.
    pub fn verify(&self, digest: &[u8], sig: &[u8]) -> bool {
        // SAFETY: valid key handle and buffers.
        unsafe { BCryptVerifySignature(self.key.0, None, digest, sig, BCRYPT_FLAGS(0)) }.is_ok()
    }
}

/// Verifies an ECDSA signature against an SPKI public key.
pub fn ecdsa_verify(spki: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    let key = tsra_crypto::EccPublicKey::from_bytes(spki).expect("SPKI");
    tsra_crypto::Verifier::verify(&mut tsra_crypto::EccAlgo::default(), &key, digest, sig)
        .unwrap_or(false)
}

/// Whether BCrypt itself accepts an ECDSA `sig` over `digest` under an
/// `ECCPUBLICBLOB` of P-256, P-384 or P-521.
pub fn bcrypt_ecdsa_verify(public_blob: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    let alg = match public_blob
        .get(4..8)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
    {
        Some(32) => BCRYPT_ECDSA_P256_ALG_HANDLE,
        Some(48) => BCRYPT_ECDSA_P384_ALG_HANDLE,
        _ => BCRYPT_ECDSA_P521_ALG_HANDLE,
    };
    let key = BKey::import(alg, BCRYPT_ECCPUBLIC_BLOB, public_blob);
    // SAFETY: valid key handle and buffers.
    unsafe { BCryptVerifySignature(key.0, None, digest, sig, BCRYPT_FLAGS(0)) }.is_ok()
}

/// A BCrypt secret handle, destroyed on drop.
struct BSecret(BCRYPT_SECRET_HANDLE);

impl Drop for BSecret {
    fn drop(&mut self) {
        // SAFETY: the handle came from BCrypt and is destroyed once.
        let _ = unsafe { BCryptDestroySecret(self.0) };
    }
}

/// An ECDH key generated by BCrypt.
pub struct HostEcdh {
    key: BKey,
    bits: u32,
    /// `ECCPUBLICBLOB`.
    pub public_blob: Vec<u8>,
}

fn ecdh_alg(bits: u32) -> BCRYPT_ALG_HANDLE {
    match bits {
        256 => BCRYPT_ECDH_P256_ALG_HANDLE,
        384 => BCRYPT_ECDH_P384_ALG_HANDLE,
        _ => BCRYPT_ECDH_P521_ALG_HANDLE,
    }
}

impl HostEcdh {
    pub fn generate(bits: u32) -> Self {
        let mut h = BCRYPT_KEY_HANDLE::default();
        // SAFETY: valid pseudo-handle and out-pointer.
        unsafe { BCryptGenerateKeyPair(ecdh_alg(bits), &mut h, bits, 0) }
            .ok()
            .expect("generate");
        let key = BKey(h);
        // SAFETY: a freshly generated key handle.
        unsafe { BCryptFinalizeKeyPair(key.0, 0) }
            .ok()
            .expect("finalize");
        Self {
            public_blob: key.export(BCRYPT_ECCPUBLIC_BLOB),
            key,
            bits,
        }
    }

    fn agree(&self, peer_public_blob: &[u8]) -> BSecret {
        let peer = BKey::import(ecdh_alg(self.bits), BCRYPT_ECCPUBLIC_BLOB, peer_public_blob);
        let mut secret = BCRYPT_SECRET_HANDLE::default();
        // SAFETY: valid key handles and out-pointer.
        unsafe { BCryptSecretAgreement(self.key.0, peer.0, &mut secret, 0) }
            .ok()
            .expect("agreement");
        BSecret(secret)
    }

    /// The raw secret agreed with `peer_public_blob` (big-endian x).
    pub fn raw_secret(&self, peer_public_blob: &[u8]) -> Vec<u8> {
        let secret = self.agree(peer_public_blob);
        let mut len = 0u32;
        // SAFETY: valid secret and out-pointer; a size query first.
        unsafe { BCryptDeriveKey(secret.0, BCRYPT_KDF_RAW_SECRET, None, None, &mut len, 0) }
            .ok()
            .expect("raw secret size");
        let mut out = vec![0u8; len as usize];
        // SAFETY: as above, with a buffer of the reported size.
        unsafe {
            BCryptDeriveKey(
                secret.0,
                BCRYPT_KDF_RAW_SECRET,
                None,
                Some(&mut out),
                &mut len,
                0,
            )
        }
        .ok()
        .expect("raw secret");
        out.truncate(len as usize);
        // BCrypt returns the raw secret little-endian.
        out.reverse();
        out
    }
}

/// SP 800-108 counter-mode HMAC KDF over `secret`, by BCrypt.
pub fn sp800_108(secret: &[u8], hash: &str, label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let mut h = BCRYPT_KEY_HANDLE::default();
    // SAFETY: valid pseudo-handle, secret and out-pointer.
    unsafe {
        BCryptGenerateSymmetricKey(BCRYPT_SP800108_CTR_HMAC_ALG_HANDLE, &mut h, None, secret, 0)
    }
    .ok()
    .expect("KDF key");
    let key = BKey(h);
    let params = vec![
        (KDF_HASH_ALGORITHM, super::wbytes(hash)),
        (KDF_LABEL, label.to_vec()),
        (KDF_CONTEXT, context.to_vec()),
    ];
    let mut out = vec![0u8; len];
    let mut written = 0u32;
    super::with_params(&params, |desc| {
        // SAFETY: valid key, descriptor and output buffer.
        unsafe { BCryptKeyDerivation(key.0, Some(desc), &mut out, &mut written, 0) }
    })
    .ok()
    .expect("BCrypt SP 800-108");
    out.truncate(written as usize);
    out
}

/// HKDF (RFC 5869) over BCrypt HMAC.
pub fn hkdf(
    hash: &str,
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: Option<&[u8]>,
    len: usize,
) -> Vec<u8> {
    let hash_len = match hash {
        "SHA256" => 32,
        "SHA384" => 48,
        _ => 64,
    };
    // An absent or empty salt is HashLen zero bytes.
    let zeros = vec![0u8; hash_len];
    let salt = salt.filter(|s| !s.is_empty()).unwrap_or(&zeros);
    let prk = hmac(hash, salt, ikm);
    let (mut okm, mut block) = (Vec::with_capacity(len), Vec::new());
    for counter in 1u8.. {
        if okm.len() >= len {
            break;
        }
        let mut input = block;
        input.extend_from_slice(info.unwrap_or(&[]));
        input.push(counter);
        block = hmac(hash, &prk, &input);
        okm.extend_from_slice(&block);
    }
    okm.truncate(len);
    okm
}

/// HMAC by BCrypt.
pub fn hmac(hash: &str, key: &[u8], data: &[u8]) -> Vec<u8> {
    let (alg, len) = match hash {
        "SHA256" => (BCRYPT_HMAC_SHA256_ALG_HANDLE, 32),
        "SHA384" => (BCRYPT_HMAC_SHA384_ALG_HANDLE, 48),
        _ => (BCRYPT_HMAC_SHA512_ALG_HANDLE, 64),
    };
    let mut out = vec![0u8; len];
    // SAFETY: valid pseudo-handle and buffers.
    unsafe { BCryptHash(alg, Some(key), data, &mut out) }
        .ok()
        .expect("HMAC");
    out
}

/// Wraps `target` with `CKM_RSA_AES_KEY_WRAP` to an SPKI RSA public key.
pub fn rsa_aes_wrap<K: ExportableKey>(spki: &[u8], hash: &str, target: &K) -> Vec<u8> {
    let public = tsra_crypto::RsaPublicKey::from_bytes(spki).expect("unwrapping key");
    tsra_crypto::KeyWrapper::wrap_vec(
        &mut tsra_crypto::RsaAesKeyWrap::new(hash_algo(hash), 32),
        &public,
        target,
    )
    .expect("wrap")
}

/// Raw key bytes, as `rsa_aes_wrap` input.
pub fn secret(bytes: &[u8]) -> tsra_crypto::GenericSecretKey {
    tsra_crypto::GenericSecretKey::from_bytes(bytes).expect("secret key")
}

/// A `PKCS11RsaAesWrapBlob` around a wrapped key.
pub fn pkcs11_wrap_blob(wrapped: &[u8], hash: &str, label: &[u8]) -> Vec<u8> {
    let hash = super::wbytes(hash);
    let mut blob = Vec::new();
    for v in [
        0x5750_4152u32,
        wrapped.len() as u32,
        hash.len() as u32,
        label.len() as u32,
    ] {
        blob.extend_from_slice(&v.to_le_bytes());
    }
    blob.extend_from_slice(wrapped);
    blob.extend_from_slice(&hash);
    blob.extend_from_slice(label);
    blob
}

/// A `CipherKeyBlob` (`NCRYPT_KEY_BLOB_HEADER`, algorithm name, key).
pub fn cipher_key_blob(algorithm: &str, key: &[u8]) -> Vec<u8> {
    let name = super::wbytes(algorithm);
    let mut blob = Vec::new();
    for v in [16u32, 0x5248_5043, name.len() as u32, key.len() as u32] {
        blob.extend_from_slice(&v.to_le_bytes());
    }
    blob.extend_from_slice(&name);
    blob.extend_from_slice(key);
    blob
}
