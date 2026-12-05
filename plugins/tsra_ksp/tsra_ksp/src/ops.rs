// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Provider operations, behind validated arguments.
//!
//! The FFI layer (`ffi::table`) converts raw CNG arguments into the typed
//! values used here; everything in this module is safe Rust. Handles are
//! resolved through the handle tables, and every key or secret handle is
//! checked to belong to the provider handle it was presented with.

use std::sync::Arc;
use std::sync::LazyLock;

use parking_lot::RwLock;

use crate::algorithms::Algorithm;
use crate::algorithms::HashAlg;
use crate::algorithms::Kdf;
use crate::algorithms::MlDsaSet;
use crate::algorithms::MlKemSet;
use crate::algorithms::Policy;
use crate::algorithms::SessionMode;
use crate::blob;
use crate::blob::MaskedKeyBlob;
use crate::cng::*;
use crate::config;
use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;
use crate::ffi::alloc::AlgorithmEntry;
use crate::ffi::args::BufferParam;
use crate::ffi::args::Output;
use crate::handles::HandleTable;
use crate::keys::KeyName;
use crate::keys::KeyObject;
use crate::keys::Material;
use crate::keys::Ready;
use crate::keys::SymSettings;
use crate::keys::aes::AesFlavor;
use crate::keys::aes::AesMaterial;
use crate::keys::aes::CipherSpec;
use crate::keys::derive::DeriveSpec;
use crate::keys::derive::SecretMaterial;
use crate::keys::ecc::EccMaterial;
use crate::keys::ecc::EccRole;
use crate::keys::hmac::HmacMaterial;
use crate::keys::import;
use crate::keys::mldsa::MlDsaInput;
use crate::keys::mldsa::MlDsaMaterial;
use crate::keys::mlkem;
use crate::keys::mlkem::MlKemMaterial;
use crate::keys::props::PropValue;
use crate::keys::props::decode_str;
use crate::keys::props::decode_u32;
use crate::keys::require_usage;
use crate::keys::rsa::RsaEncPadding;
use crate::keys::rsa::RsaMaterial;
use crate::keys::rsa::RsaSignPadding;
use crate::provider::Provider;
use crate::provider::SecretObject;
use crate::store;

pub static PROVIDERS: LazyLock<HandleTable<Provider>> = LazyLock::new(|| HandleTable::new(1));
pub static KEYS: LazyLock<HandleTable<KeyObject>> = LazyLock::new(|| HandleTable::new(2));
pub static SECRETS: LazyLock<HandleTable<SecretObject>> = LazyLock::new(|| HandleTable::new(3));

/// `AT_KEYEXCHANGE` / `AT_SIGNATURE` legacy key specs (accepted, ignored).
const LEGACY_KEY_SPECS: [u32; 3] = [0, 1, 2];

fn allow(flags: u32, allowed: u32) -> KspResult<()> {
    if flags & !allowed != 0 {
        return Err(KspError::BadFlags);
    }
    Ok(())
}

fn provider(handle: usize) -> KspResult<Arc<Provider>> {
    PROVIDERS.get(handle)
}

fn key_of(provider: &Provider, handle: usize) -> KspResult<Arc<KeyObject>> {
    let key = KEYS.get(handle)?;
    if key.provider_id != provider.id {
        return Err(KspError::InvalidHandle);
    }
    Ok(key)
}

fn secret_of(provider: &Provider, handle: usize) -> KspResult<Arc<SecretObject>> {
    let secret = SECRETS.get(handle)?;
    if secret.provider_id != provider.id {
        return Err(KspError::InvalidHandle);
    }
    Ok(secret)
}

/// Validates a key name for a new persisted key.
fn new_key_name(name: Option<&str>, machine: bool) -> KspResult<Option<KeyName>> {
    let Some(name) = name else {
        return Ok(None);
    };
    store::canonical_name(name)?;
    if name.eq_ignore_ascii_case(BUILTIN_UNWRAP_KEY_NAME) {
        return Err(KspError::Exists);
    }
    Ok(Some(KeyName {
        name: name.to_owned(),
        machine,
    }))
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

pub fn open_provider(name: Option<&str>, flags: u32) -> KspResult<usize> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    if let Some(name) = name {
        if !name.eq_ignore_ascii_case(PROVIDER_NAME) {
            return Err(KspError::InvalidParameter);
        }
    }
    PROVIDERS.insert(Arc::new(Provider::new(config::current()?)))
}

pub fn free_provider(handle: usize) -> KspResult<()> {
    PROVIDERS.remove(handle).map(drop)
}

pub fn get_provider_property(handle: usize, property: &str, flags: u32) -> KspResult<PropValue> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    provider(handle)?.get_property(property)
}

pub fn set_provider_property(
    handle: usize,
    property: &str,
    input: &[u8],
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG | NCRYPT_PERSIST_FLAG)?;
    provider(handle)?.set_property(property, input)
}

/// The capability policy: from the open device, or the union of both
/// modes when no device is reachable (for metadata queries). Also returns
/// the device, which answers whether its KDFs read the standard Z.
fn policy_for(provider: &Provider) -> (Vec<Policy>, Option<Arc<Device>>) {
    match provider.device() {
        Ok(device) => (vec![device.policy(&provider.config)], Some(device)),
        Err(_) => (
            vec![
                Policy {
                    mode: SessionMode::Legacy,
                    fips: provider.config.fips,
                },
                Policy {
                    mode: SessionMode::Ex,
                    fips: provider.config.fips,
                },
            ],
            None,
        ),
    }
}

pub fn is_alg_supported(handle: usize, algorithm: &str, flags: u32) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let provider = provider(handle)?;
    let (policies, device) = policy_for(&provider);
    let standard_z = |kdf| device.as_ref().is_some_and(|d| d.standard_z(kdf));
    let supported = match (Algorithm::parse(algorithm), Kdf::parse(algorithm)) {
        (Some(alg), _) => match &device {
            Some(device) => device.supports(&provider.config, alg),
            None => policies.iter().any(|p| p.supports(alg)),
        },
        (None, Some(kdf)) => policies
            .iter()
            .any(|p| p.supports_kdf(kdf, || standard_z(kdf))),
        (None, None) => false,
    };
    if supported {
        Ok(())
    } else {
        Err(KspError::NotSupported)
    }
}

pub fn enum_algorithms(
    handle: usize,
    operations: u32,
    flags: u32,
) -> KspResult<Vec<AlgorithmEntry<'static>>> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let provider = provider(handle)?;
    let operations = if operations == 0 { OP_ALL } else { operations };
    let mut entries: Vec<AlgorithmEntry<'static>> = Vec::new();
    let (policies, device) = policy_for(&provider);
    let standard_z = |kdf| device.as_ref().is_some_and(|d| d.standard_z(kdf));
    for policy in policies {
        for alg in policy.enumerate(operations) {
            if device
                .as_ref()
                .is_some_and(|d| !d.supports(&provider.config, alg))
            {
                continue;
            }
            if !entries.iter().any(|e| e.name == alg.name()) {
                entries.push(AlgorithmEntry {
                    name: alg.name(),
                    class: alg.class(),
                    operations: alg.operations(),
                });
            }
        }
        for kdf in policy.enumerate_kdfs(operations, standard_z) {
            if !entries.iter().any(|e| e.name == kdf.name()) {
                entries.push(AlgorithmEntry {
                    name: kdf.name(),
                    class: KEY_DERIVATION_INTERFACE,
                    operations: OP_KEY_DERIVATION,
                });
            }
        }
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Key lifecycle
// ---------------------------------------------------------------------------

pub fn create_persisted_key(
    handle: usize,
    algorithm: &str,
    name: Option<&str>,
    legacy_spec: u32,
    flags: u32,
) -> KspResult<usize> {
    allow(
        flags,
        NCRYPT_MACHINE_KEY_FLAG | NCRYPT_OVERWRITE_KEY_FLAG | NCRYPT_SILENT_FLAG,
    )?;
    if !LEGACY_KEY_SPECS.contains(&legacy_spec) {
        return Err(KspError::InvalidParameter);
    }
    let algorithm = Algorithm::parse(algorithm).ok_or(KspError::BadAlgorithm)?;
    let provider = provider(handle)?;
    let name = new_key_name(name, flags & NCRYPT_MACHINE_KEY_FLAG != 0)?;
    let key = KeyObject::new_pending(
        provider.id,
        provider.device()?,
        Arc::clone(&provider.config),
        algorithm,
        name,
        flags & NCRYPT_OVERWRITE_KEY_FLAG != 0,
    )?;
    KEYS.insert(Arc::new(key))
}

pub fn open_key(handle: usize, name: &str, legacy_spec: u32, flags: u32) -> KspResult<usize> {
    allow(flags, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG)?;
    if !LEGACY_KEY_SPECS.contains(&legacy_spec) {
        return Err(KspError::InvalidParameter);
    }
    let provider = provider(handle)?;
    if name.eq_ignore_ascii_case(BUILTIN_UNWRAP_KEY_NAME) {
        let key = KeyObject::builtin_unwrap(
            provider.id,
            provider.device()?,
            Arc::clone(&provider.config),
        )?;
        return KEYS.insert(Arc::new(key));
    }
    store::canonical_name(name)?;
    let key = KeyObject::open(
        provider.id,
        provider.device()?,
        Arc::clone(&provider.config),
        name,
        flags & NCRYPT_MACHINE_KEY_FLAG != 0,
    )?;
    KEYS.insert(Arc::new(key))
}

pub fn get_key_property(
    handle: usize,
    key: usize,
    property: &str,
    flags: u32,
) -> KspResult<PropValue> {
    allow(flags, NCRYPT_SILENT_FLAG | NCRYPT_PERSIST_ONLY_FLAG)?;
    key_of(&*provider(handle)?, key)?.get_property(property, handle)
}

pub fn set_key_property(
    handle: usize,
    key: usize,
    property: &str,
    input: &[u8],
    flags: u32,
) -> KspResult<()> {
    allow(
        flags,
        NCRYPT_SILENT_FLAG | NCRYPT_PERSIST_FLAG | NCRYPT_PERSIST_ONLY_FLAG,
    )?;
    key_of(&*provider(handle)?, key)?.set_property(property, input)
}

pub fn finalize_key(handle: usize, key: usize, flags: u32) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG | NCRYPT_NO_KEY_VALIDATION)?;
    key_of(&*provider(handle)?, key)?.finalize()
}

pub fn delete_key(handle: usize, key: usize, flags: u32) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let provider = provider(handle)?;
    key_of(&provider, key)?.delete()?;
    KEYS.remove(key).map(drop)
}

pub fn free_key(handle: usize, key: usize) -> KspResult<()> {
    let provider = provider(handle)?;
    key_of(&provider, key)?;
    KEYS.remove(key).map(drop)
}

pub fn free_secret(handle: usize, secret: usize) -> KspResult<()> {
    let provider = provider(handle)?;
    secret_of(&provider, secret)?;
    SECRETS.remove(secret).map(drop)
}

/// Snapshot of the persisted keys in a scope, for `NCryptEnumKeys`.
pub fn list_keys(
    handle: usize,
    scope: Option<&str>,
    flags: u32,
) -> KspResult<(u64, Vec<(String, String, u32)>)> {
    allow(flags, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG)?;
    if scope.is_some() {
        // Smart-card style scopes do not apply to this provider.
        return Err(KspError::NotSupported);
    }
    let provider = provider(handle)?;
    let machine = flags & NCRYPT_MACHINE_KEY_FLAG != 0;
    let records = store::KeyStore::open(&provider.config, machine)?.list()?;
    let entry_flags = if machine { NCRYPT_MACHINE_KEY_FLAG } else { 0 };
    Ok((
        provider.id,
        records
            .into_iter()
            .map(|r| (r.name, r.algorithm, entry_flags))
            .collect(),
    ))
}

/// Checks that an enumeration state belongs to `handle`'s provider.
pub fn provider_id(handle: usize) -> KspResult<u64> {
    Ok(provider(handle)?.id)
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// Padding of a signature call.
pub enum SignPadding<'a> {
    None,
    Pkcs1 {
        hash: Option<String>,
    },
    Pss {
        hash: String,
        salt: u32,
    },
    PqDsa {
        context: &'a [u8],
        prehash: Option<String>,
    },
}

fn require_no_padding(padding: &SignPadding<'_>) -> KspResult<()> {
    match padding {
        SignPadding::None => Ok(()),
        _ => Err(KspError::InvalidParameter),
    }
}

const SIGN_FLAGS: u32 = NCRYPT_SILENT_FLAG
    | NCRYPT_PAD_PKCS1_FLAG
    | NCRYPT_PAD_PSS_FLAG
    | NCRYPT_PAD_PQDSA_FLAG
    | NCRYPT_MLDSA_EXTERNAL_MU_FLAG;

/// What an ML-DSA signature covers: `data` is the message (pure ML-DSA, the
/// default), a digest when `BCRYPT_PQDSA_PADDING_INFO` names a pre-hash
/// (HashML-DSA), or the external `μ` with `NCRYPT_MLDSA_EXTERNAL_MU_FLAG`.
fn mldsa_input<'a>(
    padding: &SignPadding<'a>,
    data: &'a [u8],
    flags: u32,
) -> KspResult<MlDsaInput<'a>> {
    let (context, prehash): (&[u8], _) = match padding {
        SignPadding::None => (&[], None),
        SignPadding::PqDsa { context, prehash } => (context, prehash.as_deref()),
        _ => return Err(KspError::InvalidParameter),
    };
    if flags & NCRYPT_MLDSA_EXTERNAL_MU_FLAG != 0 {
        // `μ` already binds the message and its context.
        if !context.is_empty() || prehash.is_some() {
            return Err(KspError::InvalidParameter);
        }
        return Ok(MlDsaInput::Mu(data));
    }
    Ok(match prehash {
        None => MlDsaInput::Pure {
            context,
            message: data,
        },
        Some(name) => MlDsaInput::PreHash {
            context,
            hash: HashAlg::parse(name).ok_or(KspError::NotSupported)?,
            digest: data,
        },
    })
}

/// Only ML-DSA keys take an external `μ`.
fn check_external_mu(material: &Material, flags: u32) -> KspResult<()> {
    if flags & NCRYPT_MLDSA_EXTERNAL_MU_FLAG != 0 && !matches!(material, Material::MlDsa(_)) {
        return Err(KspError::BadFlags);
    }
    Ok(())
}

/// RSA padding of a signature over `digest`. The HSM signs DigestInfo-
/// encoded hashes only, so PKCS#1 without a hash name is refused.
fn rsa_sign_padding(
    padding: &SignPadding<'_>,
    digest: &[u8],
    policy: Policy,
) -> KspResult<RsaSignPadding> {
    let (name, salt) = match padding {
        SignPadding::Pkcs1 { hash: Some(hash) } => (hash, None),
        SignPadding::Pkcs1 { hash: None } => return Err(KspError::NotSupported),
        SignPadding::Pss { hash, salt } => (hash, Some(*salt as usize)),
        SignPadding::None | SignPadding::PqDsa { .. } => {
            return Err(KspError::InvalidParameter);
        }
    };
    let hash = HashAlg::parse(name).ok_or(KspError::NotSupported)?;
    if digest.len() != hash.digest_len() {
        return Err(KspError::InvalidParameter);
    }
    Ok(match salt {
        Some(salt) => {
            if !policy.allows_pss_salt(hash, salt) {
                return Err(KspError::InvalidParameter);
            }
            RsaSignPadding::Pss(hash, salt)
        }
        None => RsaSignPadding::Pkcs1(hash),
    })
}

pub fn sign_hash(
    handle: usize,
    key: usize,
    padding: SignPadding<'_>,
    hash: &[u8],
    out: Output<'_>,
    flags: u32,
) -> KspResult<()> {
    allow(flags, SIGN_FLAGS)?;
    let key = key_of(&*provider(handle)?, key)?;
    let ready = key.ready()?;
    require_usage(&ready, ALLOW_SIGNING_FLAG)?;
    check_external_mu(&ready.material, flags)?;
    let policy = key.policy();
    match &*ready.material {
        Material::Ecc(m) => {
            require_no_padding(&padding)?;
            // The HSM signs SHA-1 and SHA-2 digests only.
            let digest_of =
                HashAlg::from_digest_len(hash.len()).ok_or(KspError::InvalidParameter)?;
            if !policy.allows_ecdsa_hash(digest_of) {
                return Err(KspError::NotSupported);
            }
            out.fill(m.curve.signature_len(), |buf| m.sign_hash(hash, buf))
        }
        Material::Hmac(m) => {
            require_no_padding(&padding)?;
            out.fill(m.hash.tag_len(), |buf| m.sign(hash, buf))
        }
        Material::Rsa(m) => {
            let padding = rsa_sign_padding(&padding, hash, policy)?;
            if !policy.allows_signing_hash(padding.hash()) {
                return Err(KspError::NotSupported);
            }
            out.fill(m.size(), |buf| m.sign(padding, hash, buf))
        }
        Material::MlDsa(m) => {
            let input = mldsa_input(&padding, hash, flags)?;
            let session = &key.device.session;
            out.fill(m.set.signature_len(), |buf| {
                m.sign(session, &m.mu(session, input)?, buf)
            })
        }
        Material::Aes(_) | Material::MlKem(_) | Material::Secret(_) => Err(KspError::NotSupported),
    }
}

pub fn verify_signature(
    handle: usize,
    key: usize,
    padding: SignPadding<'_>,
    hash: &[u8],
    signature: &[u8],
    flags: u32,
) -> KspResult<()> {
    allow(flags, SIGN_FLAGS)?;
    let key = key_of(&*provider(handle)?, key)?;
    let ready = key.ready()?;
    check_external_mu(&ready.material, flags)?;
    let valid = match &*ready.material {
        Material::Ecc(m) => {
            require_no_padding(&padding)?;
            m.verify_hash(hash, signature)?
        }
        Material::Hmac(m) => {
            require_no_padding(&padding)?;
            m.verify(hash, signature)?
        }
        Material::Rsa(m) => {
            // Keys stay single-purpose: a decryption key verifies nothing.
            require_usage(&ready, ALLOW_SIGNING_FLAG)?;
            let padding = rsa_sign_padding(&padding, hash, key.policy())?;
            m.verify(padding, hash, signature)?
        }
        Material::MlDsa(m) => {
            let session = &key.device.session;
            let mu = m.mu(session, mldsa_input(&padding, hash, flags)?)?;
            m.verify(session, &mu, signature)?
        }
        Material::Aes(_) | Material::MlKem(_) | Material::Secret(_) => {
            return Err(KspError::NotSupported);
        }
    };
    if valid {
        Ok(())
    } else {
        Err(KspError::BadSignature)
    }
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

/// AES-GCM parameters from `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`.
pub struct GcmArgs<'a> {
    pub nonce: &'a [u8],
    pub aad: &'a [u8],
    pub tag: &'a mut [u8],
}

/// Padding of an encryption call.
pub enum CipherArgs<'a> {
    None,
    /// `NCRYPT_PAD_CIPHER_FLAG` with `NCRYPT_CIPHER_PADDING_INFO`.
    Symmetric {
        padding: bool,
        iv: Option<&'a mut [u8]>,
        gcm: Option<GcmArgs<'a>>,
    },
    /// `NCRYPT_PAD_OAEP_FLAG` with `BCRYPT_OAEP_PADDING_INFO`.
    Oaep {
        hash: String,
        label: &'a [u8],
    },
    /// `NCRYPT_PAD_PKCS1_FLAG`.
    Pkcs1,
}

fn xts_tweak(iv: Option<&mut [u8]>) -> KspResult<[u8; 16]> {
    let mut tweak = [0u8; 16];
    match iv {
        // The data-unit number, little-endian, as BCrypt XTS-AES takes it.
        Some(iv) if iv.len() == 8 || iv.len() == 16 => {
            tweak[..iv.len()].copy_from_slice(iv);
            Ok(tweak)
        }
        _ => Err(KspError::InvalidParameter),
    }
}

fn aes_spec<'a>(
    material: &AesMaterial,
    sym: SymSettings,
    policy: Policy,
    args: CipherArgs<'a>,
) -> KspResult<CipherSpec<'a>> {
    let (padding, iv, gcm) = match args {
        CipherArgs::None => (false, None, None),
        CipherArgs::Symmetric { padding, iv, gcm } => (padding, iv, gcm),
        CipherArgs::Oaep { .. } | CipherArgs::Pkcs1 => return Err(KspError::InvalidParameter),
    };
    match material.flavor() {
        AesFlavor::Xts => {
            if padding || gcm.is_some() {
                return Err(KspError::InvalidParameter);
            }
            Ok(CipherSpec::Xts {
                tweak: xts_tweak(iv)?,
                data_unit: sym.message_block_length as usize,
            })
        }
        AesFlavor::Gcm => {
            let gcm = gcm.ok_or(KspError::InvalidParameter)?;
            if padding {
                return Err(KspError::InvalidParameter);
            }
            Ok(CipherSpec::Gcm {
                nonce: gcm.nonce,
                aad: gcm.aad,
                tag: gcm.tag,
            })
        }
        AesFlavor::Plain => {
            if gcm.is_some() {
                return Err(KspError::InvalidParameter);
            }
            if !policy.supports_chaining(sym.chaining_mode) {
                return Err(KspError::NotSupported);
            }
            Ok(CipherSpec::Block {
                mode: sym.chaining_mode,
                iv,
                padding,
            })
        }
    }
}

const CIPHER_FLAGS: u32 = NCRYPT_SILENT_FLAG
    | NCRYPT_PAD_CIPHER_FLAG
    | NCRYPT_PAD_OAEP_FLAG
    | NCRYPT_PAD_PKCS1_FLAG
    | NCRYPT_NO_PADDING_FLAG;

fn rsa_enc_padding(args: CipherArgs<'_>, policy: Policy) -> KspResult<RsaEncPadding> {
    match args {
        CipherArgs::Oaep { hash, label } => Ok(RsaEncPadding::Oaep(
            HashAlg::parse(&hash).ok_or(KspError::NotSupported)?,
            label.to_vec(),
        )),
        CipherArgs::Pkcs1 if policy.allows_rsa_pkcs1_decrypt() => Ok(RsaEncPadding::Pkcs1),
        // Raw RSA is not offered; the FIPS policy refuses PKCS#1 v1.5.
        CipherArgs::Pkcs1 | CipherArgs::None => Err(KspError::NotSupported),
        CipherArgs::Symmetric { .. } => Err(KspError::InvalidParameter),
    }
}

pub fn crypt(
    handle: usize,
    key: usize,
    args: CipherArgs<'_>,
    input: &[u8],
    out: Output<'_>,
    flags: u32,
    encrypt: bool,
) -> KspResult<()> {
    allow(flags, CIPHER_FLAGS)?;
    let key = key_of(&*provider(handle)?, key)?;
    let ready = key.ready()?;
    match &*ready.material {
        Material::Aes(m) => {
            require_usage(&ready, ALLOW_DECRYPT_FLAG)?;
            let sym = *ready.sym.read();
            let spec = aes_spec(m, sym, key.policy(), args)?;
            let needed = AesMaterial::output_len(&spec, input.len(), encrypt)?;
            out.fill(needed, |buf| m.crypt(spec, input, buf, encrypt))
        }
        Material::Rsa(m) => {
            // Encryption too: a signing key is never used for encryption.
            require_usage(&ready, ALLOW_DECRYPT_FLAG)?;
            let padding = rsa_enc_padding(args, key.policy())?;
            if encrypt {
                out.fill(m.size(), |buf| m.encrypt(&padding, input, buf))
            } else {
                out.fill(m.size(), |buf| m.decrypt(&padding, input, buf))
            }
        }
        // ML-KEM keys encapsulate (`NCryptEncapsulate`) rather than encrypt.
        Material::Ecc(_)
        | Material::Hmac(_)
        | Material::MlDsa(_)
        | Material::MlKem(_)
        | Material::Secret(_) => Err(KspError::NotSupported),
    }
}

// ---------------------------------------------------------------------------
// Key encapsulation
// ---------------------------------------------------------------------------

/// `NCryptEncapsulate`: encapsulates a fresh shared secret to an ML-KEM
/// key. The secret is returned masked, in a `TsraMaskedKeyBlob` that
/// `NCryptImportKey` turns into a key for `NCryptKeyDerivation`. A size
/// query (either buffer null) reports both lengths without encapsulating.
pub fn encapsulate(
    handle: usize,
    key: usize,
    secret_out: Output<'_>,
    ciphertext_out: Output<'_>,
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let key = key_of(&*provider(handle)?, key)?;
    let ready = key.ready()?;
    let Material::MlKem(m) = &*ready.material else {
        return Err(KspError::NotSupported);
    };
    require_usage(&ready, ALLOW_DECRYPT_FLAG)?;
    let (secret_len, ciphertext_len) = (mlkem::secret_blob_len(), m.set.ciphertext_len());
    let query = secret_out.is_query() || ciphertext_out.is_query();
    if query || secret_out.too_small(secret_len) || ciphertext_out.too_small(ciphertext_len) {
        secret_out.query(secret_len)?;
        ciphertext_out.query(ciphertext_len)?;
        return if query {
            Ok(())
        } else {
            Err(KspError::BufferTooSmall)
        };
    }
    let (ciphertext, secret) = m.encapsulate(&key.device.session)?;
    let blob = mlkem::secret_blob(key.device.mode, &secret)?;
    if secret_out.too_small(blob.len()) {
        // The device's masked format grew; the next query reports it.
        secret_out.query(blob.len())?;
        ciphertext_out.query(ciphertext.len())?;
        return Err(KspError::BufferTooSmall);
    }
    secret_out.put(&blob)?;
    ciphertext_out.put(&ciphertext)
}

/// `NCryptDecapsulate`: the shared secret an ML-KEM ciphertext carries,
/// masked as `NCryptEncapsulate` returns it.
pub fn decapsulate(
    handle: usize,
    key: usize,
    ciphertext: &[u8],
    out: Output<'_>,
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let key = key_of(&*provider(handle)?, key)?;
    let ready = key.ready()?;
    let Material::MlKem(m) = &*ready.material else {
        return Err(KspError::NotSupported);
    };
    require_usage(&ready, ALLOW_DECRYPT_FLAG)?;
    if !ready.material.has_private() {
        return Err(KspError::NotSupported);
    }
    let needed = mlkem::secret_blob_len();
    if out.is_query() {
        return out.query(needed);
    }
    if out.too_small(needed) {
        out.query(needed)?;
        return Err(KspError::BufferTooSmall);
    }
    let secret = m.decapsulate(&key.device.session, ciphertext)?;
    out.put(&mlkem::secret_blob(key.device.mode, &secret)?)
}

// ---------------------------------------------------------------------------
// Agreement
// ---------------------------------------------------------------------------

pub fn secret_agreement(
    handle: usize,
    private: usize,
    public: usize,
    flags: u32,
) -> KspResult<usize> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let provider = provider(handle)?;
    let private = key_of(&provider, private)?;
    let public = key_of(&provider, public)?;
    let (mine, theirs) = (private.ready()?, public.ready()?);
    require_usage(&mine, ALLOW_KEY_AGREEMENT_FLAG)?;
    let (Material::Ecc(mine_ecc), Material::Ecc(peer)) = (&*mine.material, &*theirs.material)
    else {
        return Err(KspError::InvalidParameter);
    };
    let secret = mine_ecc.agree(&private.device.session, peer)?;
    SECRETS.insert(Arc::new(SecretObject {
        provider_id: provider.id,
        device: Arc::clone(&private.device),
        secret,
    }))
}

// ---------------------------------------------------------------------------
// Import and export
// ---------------------------------------------------------------------------

fn param_name(params: &[BufferParam<'_>]) -> KspResult<Option<String>> {
    params
        .iter()
        .find(|p| p.kind == NCRYPTBUFFER_PKCS_KEY_NAME)
        .map(|p| decode_str(p.data))
        .transpose()
}

/// The algorithm a caller named for the imported key, if any.
fn param_algorithm(params: &[BufferParam<'_>]) -> KspResult<Option<Algorithm>> {
    params
        .iter()
        .find(|p| p.kind == NCRYPTBUFFER_PKCS_ALG_ID)
        .map(|p| Algorithm::parse(&decode_str(p.data)?).ok_or(KspError::BadAlgorithm))
        .transpose()
}

fn unmask(device: &crate::device::Device, blob: &MaskedKeyBlob) -> KspResult<Material> {
    let session = &device.session;
    Ok(match blob.algorithm {
        Algorithm::Ecdsa(_) | Algorithm::Ecdh(_) => {
            Material::Ecc(EccMaterial::unmask(session, &blob.masked)?)
        }
        Algorithm::Aes | Algorithm::XtsAes => Material::Aes(AesMaterial::unmask(
            session,
            AesFlavor::from_code(blob.aes_flavor)?,
            &blob.masked,
        )?),
        Algorithm::Hmac(_) => Material::Hmac(HmacMaterial::unmask(session, &blob.masked)?),
        Algorithm::Rsa => Material::Rsa(RsaMaterial::unmask(session, &blob.masked)?),
        Algorithm::MlDsa => Material::MlDsa(MlDsaMaterial::from_masked(
            session,
            &blob.masked,
            &blob.public,
        )?),
        Algorithm::MlKem => Material::MlKem(MlKemMaterial::from_masked(
            device,
            &blob.masked,
            &blob.public,
        )?),
        Algorithm::Kdf(_) => Material::Secret(SecretMaterial::unmask(session, &blob.masked)?),
    })
}

fn default_sym(algorithm: Algorithm) -> SymSettings {
    SymSettings {
        chaining_mode: crate::algorithms::ChainingMode::Cbc,
        message_block_length: if algorithm == Algorithm::XtsAes {
            crate::keys::DEFAULT_XTS_DATA_UNIT
        } else {
            0
        },
    }
}

fn leading_magic(data: &[u8]) -> KspResult<u32> {
    let bytes: [u8; 4] = data
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or(KspError::BadData)?;
    Ok(u32::from_le_bytes(bytes))
}

/// An ephemeral public key; it verifies, encrypts or agrees on the host.
fn import_public(provider: &Provider, blob_type: &str, data: &[u8]) -> KspResult<KeyObject> {
    let generic = blob_type == BLOB_PUBLIC_KEY;
    let rsa = blob_type == BLOB_RSA_PUBLIC || (generic && leading_magic(data)? == RSA_PUBLIC_MAGIC);
    let mldsa =
        blob_type == BLOB_PQDSA_PUBLIC || (generic && leading_magic(data)? == ML_DSA_PUBLIC_MAGIC);
    let mlkem =
        blob_type == BLOB_ML_KEM_PUBLIC || (generic && leading_magic(data)? == ML_KEM_PUBLIC_MAGIC);
    let (algorithm, material, key_usage) = if mldsa {
        let blob = blob::decode_pq_public(data)?;
        let set = MlDsaSet::parse(&blob.parameter_set).ok_or(KspError::NotSupported)?;
        if blob.magic != ML_DSA_PUBLIC_MAGIC || blob.key.len() != set.public_key_len() {
            return Err(KspError::BadData);
        }
        if !provider
            .device()?
            .policy(&provider.config)
            .supports(Algorithm::MlDsa)
        {
            return Err(KspError::NotSupported);
        }
        (
            Algorithm::MlDsa,
            Material::MlDsa(MlDsaMaterial::from_public(&blob.key)?),
            ALLOW_SIGNING_FLAG,
        )
    } else if mlkem {
        let blob = blob::decode_pq_public(data)?;
        let set = MlKemSet::parse(&blob.parameter_set).ok_or(KspError::NotSupported)?;
        if blob.magic != ML_KEM_PUBLIC_MAGIC || blob.key.len() != set.public_key_len() {
            return Err(KspError::BadData);
        }
        if !provider
            .device()?
            .supports(&provider.config, Algorithm::MlKem)
        {
            return Err(KspError::NotSupported);
        }
        (
            Algorithm::MlKem,
            Material::MlKem(MlKemMaterial::from_public(&blob.key)?),
            ALLOW_DECRYPT_FLAG,
        )
    } else if rsa {
        let material = RsaMaterial::from_public_blob(data)?;
        (
            Algorithm::Rsa,
            Material::Rsa(material),
            ALLOW_SIGNING_FLAG | ALLOW_DECRYPT_FLAG,
        )
    } else {
        let blob = blob::decode_ecc_public(data)?;
        let role = if matches!(blob.algorithm, Algorithm::Ecdsa(_)) {
            EccRole::Sign
        } else {
            EccRole::Derive
        };
        let material = Material::Ecc(EccMaterial::from_public(
            blob.curve, role, &blob.x, &blob.y,
        )?);
        let usage = material.natural_usage();
        (blob.algorithm, material, usage)
    };
    Ok(KeyObject::new_ready(
        provider.id,
        provider.device()?,
        Arc::clone(&provider.config),
        algorithm,
        None,
        Ready {
            material: Arc::new(material),
            export_policy: 0,
            key_usage,
            sym: RwLock::new(default_sym(algorithm)),
        },
    ))
}

/// A masked key from a `TsraMaskedKeyBlob` backup, re-persisted if named.
fn import_masked(
    provider: &Provider,
    name: Option<KeyName>,
    data: &[u8],
    overwrite: bool,
) -> KspResult<KeyObject> {
    let device = provider.device()?;
    let blob = MaskedKeyBlob::decode(data)?;
    if blob.mode != device.mode || !device.supports(&provider.config, blob.algorithm) {
        return Err(KspError::NotSupported);
    }
    // A shared secret lasts only as long as the HSM session: never persisted.
    if name.is_some() && matches!(blob.algorithm, Algorithm::Kdf(_)) {
        return Err(KspError::NotSupported);
    }
    let material = unmask(&device, &blob)?;
    let key_usage = material.natural_usage();
    let key = KeyObject::new_ready(
        provider.id,
        device,
        Arc::clone(&provider.config),
        blob.algorithm,
        name,
        Ready {
            material: Arc::new(material),
            export_policy: 0,
            key_usage,
            sym: RwLock::new(default_sym(blob.algorithm)),
        },
    );
    if key.name.is_some() {
        key.persist(overwrite)?;
    }
    Ok(key)
}

/// The plaintext blob type a `PRIVATEBLOB` stands for.
fn private_blob_type(data: &[u8]) -> KspResult<&'static str> {
    Ok(match leading_magic(data)? {
        RSA_PRIVATE_MAGIC => BLOB_RSA_PRIVATE,
        RSA_FULL_PRIVATE_MAGIC => BLOB_RSA_FULL_PRIVATE,
        ECDSA_P256_PRIVATE_MAGIC
        | ECDSA_P384_PRIVATE_MAGIC
        | ECDSA_P521_PRIVATE_MAGIC
        | ECDH_P256_PRIVATE_MAGIC
        | ECDH_P384_PRIVATE_MAGIC
        | ECDH_P521_PRIVATE_MAGIC => BLOB_ECC_PRIVATE,
        _ => return Err(KspError::BadType),
    })
}

const IMPORT_FLAGS: u32 = NCRYPT_SILENT_FLAG
    | NCRYPT_MACHINE_KEY_FLAG
    | NCRYPT_OVERWRITE_KEY_FLAG
    | NCRYPT_NO_KEY_VALIDATION
    | NCRYPT_DO_NOT_FINALIZE_FLAG;

pub fn import_key(
    handle: usize,
    import_key: usize,
    blob_type: &str,
    params: &[BufferParam<'_>],
    data: &[u8],
    flags: u32,
) -> KspResult<usize> {
    allow(flags, IMPORT_FLAGS)?;
    let provider = provider(handle)?;
    if import_key != 0 {
        // Only caller-wrapped keys name an import key: the unwrapping key.
        if !key_of(&provider, import_key)?.is_builtin() {
            return Err(KspError::InvalidParameter);
        }
        if blob_type != BLOB_PKCS11_RSA_AES_WRAP {
            return Err(KspError::BadType);
        }
    }
    let name = new_key_name(
        param_name(params)?.as_deref(),
        flags & NCRYPT_MACHINE_KEY_FLAG != 0,
    )?;
    let overwrite = flags & NCRYPT_OVERWRITE_KEY_FLAG != 0;
    let finalize = flags & NCRYPT_DO_NOT_FINALIZE_FLAG == 0;
    let hint = param_algorithm(params)?;
    let plain = match blob_type {
        BLOB_RSA_PUBLIC | BLOB_ECC_PUBLIC | BLOB_PQDSA_PUBLIC | BLOB_ML_KEM_PUBLIC
        | BLOB_PUBLIC_KEY => {
            if name.is_some() {
                return Err(KspError::NotSupported);
            }
            if !finalize {
                return Err(KspError::BadFlags);
            }
            return KEYS.insert(Arc::new(import_public(&provider, blob_type, data)?));
        }
        BLOB_TSRA_MASKED_KEY | BLOB_OPAQUE => {
            if !finalize {
                return Err(KspError::BadFlags);
            }
            return KEYS.insert(Arc::new(import_masked(&provider, name, data, overwrite)?));
        }
        BLOB_PKCS11_RSA_AES_WRAP => {
            import::parse_wrapped(hint.ok_or(KspError::InvalidParameter)?, data)?
        }
        BLOB_PRIVATE_KEY => {
            import::parse(private_blob_type(data)?, data, hint, provider.config.fips)?
        }
        BLOB_RSA_PRIVATE
        | BLOB_RSA_FULL_PRIVATE
        | BLOB_PKCS8_PRIVATE
        | BLOB_ECC_PRIVATE
        | BLOB_CIPHER_KEY => import::parse(blob_type, data, hint, provider.config.fips)?,
        _ => return Err(KspError::BadType),
    };
    let key = KeyObject::new_import(
        provider.id,
        provider.device()?,
        Arc::clone(&provider.config),
        plain,
        name,
        overwrite,
    )?;
    if finalize {
        key.finalize()?;
    }
    KEYS.insert(Arc::new(key))
}

pub fn export_key(
    handle: usize,
    key: usize,
    export_key: usize,
    blob_type: &str,
    out: Output<'_>,
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    if export_key != 0 {
        return Err(KspError::NotSupported);
    }
    let key = key_of(&*provider(handle)?, key)?;
    let ready = key.ready()?;
    match (blob_type, &*ready.material) {
        (BLOB_ECC_PUBLIC | BLOB_PUBLIC_KEY, Material::Ecc(m)) => {
            out.put(&blob::encode_ecc_public(key.algorithm, m.curve, &m.x, &m.y))
        }
        (BLOB_RSA_PUBLIC | BLOB_PUBLIC_KEY, Material::Rsa(m)) => out.put(&m.public_blob()),
        (BLOB_PQDSA_PUBLIC | BLOB_PUBLIC_KEY, Material::MlDsa(m)) => out.put(
            &blob::encode_pq_public(ML_DSA_PUBLIC_MAGIC, m.set.name(), &m.public),
        ),
        (BLOB_ML_KEM_PUBLIC | BLOB_PUBLIC_KEY, Material::MlKem(m)) => out.put(
            &blob::encode_pq_public(ML_KEM_PUBLIC_MAGIC, m.set.name(), &m.public),
        ),
        (BLOB_OPAQUE_TRANSPORT, Material::Ecc(_) | Material::Rsa(_)) => {
            out.put(&ready.material.public_bytes())
        }
        (BLOB_TSRA_MASKED_KEY | BLOB_OPAQUE, material) => {
            if ready.export_policy & (ALLOW_EXPORT_FLAG | ALLOW_ARCHIVING_FLAG) == 0 {
                return Err(KspError::Permission);
            }
            if !material.has_private() {
                return Err(KspError::BadType);
            }
            out.put(&masked_blob(key.algorithm, &key.device, material)?.encode())
        }
        _ => Err(KspError::BadType),
    }
}

/// A `TsraMaskedKeyBlob` for device key material.
fn masked_blob(
    algorithm: Algorithm,
    device: &crate::device::Device,
    material: &Material,
) -> KspResult<MaskedKeyBlob> {
    Ok(MaskedKeyBlob {
        algorithm,
        mode: device.mode,
        aes_flavor: match material {
            Material::Aes(m) => m.flavor().code(),
            _ => 0,
        },
        masked: material.masked()?,
        public: match material {
            Material::MlDsa(m) => m.public.clone(),
            Material::MlKem(m) => m.public.clone(),
            _ => Vec::new(),
        },
    })
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

/// Validates `NCryptDeriveKey` parameters: the hash (`KDF_HASH_ALGORITHM`,
/// SHA-256 by default), the HKDF salt and info or SP 800-108 label and
/// context, and the derived key's algorithm (`NCRYPTBUFFER_PKCS_ALG_ID`, AES
/// by default) and size (`KDF_KEYBITLENGTH`). Unknown parameters are refused
/// rather than ignored, since ignoring one would change the derived key.
fn derive_spec(kdf: Kdf, params: &[BufferParam<'_>]) -> KspResult<DeriveSpec> {
    let (mut hash, mut first, mut second, mut target, mut bits) = (None, None, None, None, None);
    fn set<T>(slot: &mut Option<T>, value: T) -> KspResult<()> {
        if slot.replace(value).is_some() {
            return Err(KspError::InvalidParameter);
        }
        Ok(())
    }
    for p in params {
        match (p.kind, kdf) {
            (KDF_HASH_ALGORITHM, _) => set(
                &mut hash,
                HashAlg::parse(&decode_str(p.data)?).ok_or(KspError::NotSupported)?,
            )?,
            (KDF_HKDF_SALT, Kdf::Hkdf) | (KDF_LABEL, Kdf::Sp800108CtrHmac) => {
                set(&mut first, p.data.to_vec())?;
            }
            (KDF_HKDF_INFO, Kdf::Hkdf) | (KDF_CONTEXT, Kdf::Sp800108CtrHmac) => {
                set(&mut second, p.data.to_vec())?;
            }
            (NCRYPTBUFFER_PKCS_ALG_ID, _) => set(
                &mut target,
                Algorithm::parse(&decode_str(p.data)?).ok_or(KspError::BadAlgorithm)?,
            )?,
            (KDF_KEYBITLENGTH, _) => set(&mut bits, decode_u32(p.data)?)?,
            _ => return Err(KspError::NotSupported),
        }
    }
    let hash = hash.unwrap_or(HashAlg::Sha256);
    let target = target.unwrap_or(Algorithm::Aes);
    let bits = match target {
        Algorithm::Aes => bits.unwrap_or(256),
        Algorithm::Hmac(h) => bits.unwrap_or(HmacMaterial::bits(h)),
        _ => return Err(KspError::NotSupported),
    };
    let valid = match target {
        Algorithm::Aes => crate::keys::derive::AES_SIZES.contains(&bits),
        Algorithm::Hmac(h) => bits == HmacMaterial::bits(h),
        _ => false,
    };
    if !valid {
        return Err(KspError::InvalidParameter);
    }
    Ok(DeriveSpec {
        kdf,
        hash,
        salt_or_label: first,
        info_or_context: second,
        target,
        bits,
    })
}

/// `NCryptDeriveKey`: derives an AES or HMAC key from an agreed secret and
/// returns it as a `TsraMaskedKeyBlob`.
pub fn derive_key(
    handle: usize,
    secret: usize,
    kdf: &str,
    params: &[BufferParam<'_>],
    out: Output<'_>,
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let provider = provider(handle)?;
    let secret = secret_of(&provider, secret)?;
    // Raw-secret KDFs (HASH, HMAC, TLS_PRF, SP800_56A_CONCAT, TRUNCATE) would
    // release key material from the HSM.
    let kdf = Kdf::parse(kdf).ok_or(KspError::NotSupported)?;
    let device = &secret.device;
    if !device
        .policy(&provider.config)
        .supports_kdf(kdf, || device.standard_z(kdf))
    {
        return Err(KspError::NotSupported);
    }
    derive_to_blob(device, &secret.secret, kdf, params, out)
}

/// `NCryptKeyDerivation`: derives an AES or HMAC key from a key-derivation
/// key (an imported ML-KEM shared secret), with the KDF the key names and
/// the parameters of `NCryptDeriveKey`, and returns it as a
/// `TsraMaskedKeyBlob`. The key size is `KDF_KEYBITLENGTH`, not the output
/// buffer size.
pub fn key_derivation(
    handle: usize,
    key: usize,
    params: &[BufferParam<'_>],
    out: Output<'_>,
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    let key = key_of(&*provider(handle)?, key)?;
    let ready = key.ready()?;
    let (Algorithm::Kdf(kdf), Material::Secret(secret)) = (key.algorithm, &*ready.material) else {
        return Err(KspError::NotSupported);
    };
    require_usage(&ready, ALLOW_KEY_AGREEMENT_FLAG)?;
    if !key.policy().supports(key.algorithm) {
        return Err(KspError::NotSupported);
    }
    derive_to_blob(&key.device, &secret.secret, kdf, params, out)
}

/// Derives the key `params` describe from `secret` as a `TsraMaskedKeyBlob`.
/// A size query derives too, as the masked size is known only afterwards;
/// derivation is deterministic.
fn derive_to_blob(
    device: &Device,
    secret: &tsra_api::HsmGenericSecretKey,
    kdf: Kdf,
    params: &[BufferParam<'_>],
    out: Output<'_>,
) -> KspResult<()> {
    let spec = derive_spec(kdf, params)?;
    let material = crate::keys::derive::derive(device, secret, &spec)?;
    out.put(&masked_blob(spec.target, device, &material)?.encode())
}

// ---------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------

/// The TSRA key report claim; 0 is accepted as an alias, as the AziHSM
/// provider used it.
fn check_claim_type(claim_type: u32) -> KspResult<()> {
    if claim_type == CLAIM_TYPE_TSRA_KEY_REPORT || claim_type == 0 {
        Ok(())
    } else {
        Err(KspError::NotSupported)
    }
}

/// The claim's single `NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE` parameter.
fn claim_nonce<'a>(params: &[BufferParam<'a>]) -> KspResult<&'a [u8]> {
    match params {
        [p] if p.kind == NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE => Ok(p.data),
        _ => Err(KspError::InvalidParameter),
    }
}

/// `NCryptCreateClaim`: attests a key's HSM private half. The partition
/// identity key is the only authority, so no authority key is taken.
pub fn create_claim(
    handle: usize,
    subject: usize,
    authority: usize,
    claim_type: u32,
    params: &[BufferParam<'_>],
    out: Output<'_>,
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    check_claim_type(claim_type)?;
    if authority != 0 {
        return Err(KspError::InvalidParameter);
    }
    let provider = provider(handle)?;
    let key = key_of(&provider, subject)?;
    // EX partitions hold the unwrapping key internally; the firmware
    // reports only keys the host holds masked.
    if key.is_builtin() && key.device.mode == SessionMode::Ex {
        return Err(KspError::NotSupported);
    }
    let ready = key.ready()?;
    crate::claims::create(&key.device, &ready.material, claim_nonce(params)?, out)
}

/// `NCryptVerifyClaim`: verifies that `blob` attests `subject` (which may
/// be a public key imported from another machine) for the nonce.
#[allow(clippy::too_many_arguments)]
pub fn verify_claim(
    handle: usize,
    subject: usize,
    authority: usize,
    claim_type: u32,
    params: &[BufferParam<'_>],
    blob: &[u8],
    wants_output: bool,
    flags: u32,
) -> KspResult<()> {
    allow(flags, NCRYPT_SILENT_FLAG)?;
    check_claim_type(claim_type)?;
    if authority != 0 || wants_output {
        return Err(KspError::InvalidParameter);
    }
    let provider = provider(handle)?;
    let key = key_of(&provider, subject)?;
    let ready = key.ready()?;
    crate::claims::verify(&key.device, &ready.material, claim_nonce(params)?, blob)
}
