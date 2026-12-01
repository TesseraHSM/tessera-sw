// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key objects behind `NCRYPT_KEY_HANDLE`s.
//!
//! A key starts *pending* (`NCryptCreatePersistedKey`, or `NCryptImportKey`
//! with `NCRYPT_DO_NOT_FINALIZE_FLAG`), takes properties, and becomes
//! *ready* at `NCryptFinalizeKey`, which generates or imports it in the HSM
//! and, for a named key, persists its masked blob. Opening or importing a
//! key yields a ready key directly. Operations clone the ready state's `Arc`
//! under a short read lock, so no key lock is held across device I/O.

pub mod aes;
pub mod cache;
pub mod derive;
pub mod ecc;
pub mod hmac;
pub mod import;
pub mod mldsa;
pub mod mlkem;
pub mod pairwise;
pub mod props;
pub mod rsa;

use std::sync::Arc;

use parking_lot::RwLock;

use self::aes::AesFlavor;
use self::aes::AesMaterial;
use self::derive::SecretMaterial;
use self::ecc::EccMaterial;
use self::ecc::EccRole;
use self::hmac::HmacMaterial;
use self::import::ImportUsage;
use self::import::PlainKey;
use self::mldsa::MlDsaMaterial;
use self::mlkem::MlKemMaterial;
use self::props::PropValue;
use self::props::decode_str;
use self::props::decode_u32;
use self::props::u32_struct;
use self::rsa::RsaMaterial;
use crate::algorithms::Algorithm;
use crate::algorithms::ChainingMode;
use crate::algorithms::Curve;
use crate::algorithms::MlDsaSet;
use crate::algorithms::MlKemSet;
use crate::algorithms::Policy;
use crate::cng::*;
use crate::config::Config;
use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;
use crate::store::KeyRecord;
use crate::store::KeyStore;
use crate::store::name_label;

/// Default AES-XTS data unit (`MessageBlockLength`), in bytes.
pub const DEFAULT_XTS_DATA_UNIT: u32 = 4096;
/// Largest AES-XTS data unit the HSM supports.
pub const MAX_XTS_DATA_UNIT: u32 = 8192;

/// Key material in its algorithm-specific form.
pub enum Material {
    Ecc(EccMaterial),
    Aes(AesMaterial),
    Hmac(HmacMaterial),
    Rsa(RsaMaterial),
    MlDsa(MlDsaMaterial),
    MlKem(MlKemMaterial),
    /// A shared secret, as a key-derivation key.
    Secret(SecretMaterial),
}

impl Material {
    pub fn masked(&self) -> KspResult<Vec<u8>> {
        match self {
            Material::Ecc(m) => m.masked(),
            Material::Aes(m) => m.masked(),
            Material::Hmac(m) => m.masked(),
            Material::Rsa(m) => m.masked(),
            Material::MlDsa(m) => m.masked(),
            Material::MlKem(m) => m.masked(),
            Material::Secret(m) => m.masked(),
        }
    }

    fn label(&self) -> Vec<u8> {
        match self {
            Material::Ecc(m) => m.label(),
            Material::Aes(m) => m.label(),
            Material::Hmac(m) => m.label(),
            Material::Rsa(m) => m.label(),
            // Post-quantum keys carry a fixed device label, so their name is
            // not bound to the blob (see `MlDsaMaterial`); secrets are never
            // persisted.
            Material::MlDsa(_) | Material::MlKem(_) | Material::Secret(_) => Vec::new(),
        }
    }

    /// SubjectPublicKeyInfo DER of an RSA or EC key, the encoded public key
    /// of a post-quantum key; empty for symmetric keys and secrets.
    pub fn public_bytes(&self) -> Vec<u8> {
        match self {
            Material::Ecc(m) => m.public_der.clone(),
            Material::Rsa(m) => m.public_der.clone(),
            Material::MlDsa(m) => m.public.clone(),
            Material::MlKem(m) => m.public.clone(),
            Material::Aes(_) | Material::Hmac(_) | Material::Secret(_) => Vec::new(),
        }
    }

    pub fn has_private(&self) -> bool {
        match self {
            Material::Ecc(m) => m.private.is_some(),
            Material::Rsa(m) => m.private.is_some(),
            Material::MlDsa(m) => m.masked.is_some(),
            Material::MlKem(m) => m.masked.is_some(),
            Material::Aes(_) | Material::Hmac(_) | Material::Secret(_) => true,
        }
    }

    pub fn bits(&self) -> u32 {
        match self {
            Material::Ecc(m) => m.curve.bits(),
            Material::Aes(m) => m.bits,
            Material::Hmac(m) => HmacMaterial::bits(m.hash),
            Material::Rsa(m) => m.bits,
            Material::MlDsa(m) => m.set.strength_bits(),
            Material::MlKem(m) => m.set.strength_bits(),
            Material::Secret(m) => m.bits(),
        }
    }

    /// The CNG usages the device key permits.
    pub fn natural_usage(&self) -> u32 {
        match self {
            Material::Ecc(m) if m.role == EccRole::Sign => ALLOW_SIGNING_FLAG,
            Material::Ecc(_) | Material::Secret(_) => ALLOW_KEY_AGREEMENT_FLAG,
            Material::Rsa(m) => m.natural_usage(),
            Material::Aes(_) => ALLOW_ALL_USAGES,
            Material::Hmac(_) | Material::MlDsa(_) => ALLOW_SIGNING_FLAG,
            Material::MlKem(_) => ALLOW_DECRYPT_FLAG,
        }
    }
}

/// Name and scope of a persisted key.
#[derive(Clone, Debug)]
pub struct KeyName {
    pub name: String,
    pub machine: bool,
}

/// Mutable symmetric-key settings.
#[derive(Clone, Copy, Debug)]
pub struct SymSettings {
    pub chaining_mode: ChainingMode,
    pub message_block_length: u32,
}

/// Properties collected before finalization.
#[derive(Clone, Debug)]
struct Pending {
    length: Option<u32>,
    curve: Option<Curve>,
    export_policy: u32,
    key_usage: Option<u32>,
    sym: SymSettings,
    /// `ParameterSetName` of a post-quantum key.
    parameter_set: Option<&'static str>,
    overwrite: bool,
    /// Material of an import awaiting finalization (wiped on drop).
    import: Option<Arc<PlainKey>>,
}

/// A usable key.
pub struct Ready {
    /// Shared with the open-key cache and other handles to the same record.
    pub material: Arc<Material>,
    pub export_policy: u32,
    pub key_usage: u32,
    pub sym: RwLock<SymSettings>,
}

enum State {
    Pending(Pending),
    Ready(Arc<Ready>),
    Deleted,
}

/// An object behind an `NCRYPT_KEY_HANDLE`.
pub struct KeyObject {
    pub provider_id: u64,
    pub device: Arc<Device>,
    pub config: Arc<Config>,
    pub algorithm: Algorithm,
    pub name: Option<KeyName>,
    state: RwLock<State>,
    use_context: RwLock<Option<String>>,
    /// The partition unwrapping key (`BUILTIN_UNWRAP_KEY_NAME`).
    builtin: bool,
}

fn default_usage(alg: Algorithm) -> u32 {
    match alg {
        // RSA keys are single-purpose in the HSM; signing is the default.
        Algorithm::Ecdsa(_) | Algorithm::Hmac(_) | Algorithm::MlDsa | Algorithm::Rsa => {
            ALLOW_SIGNING_FLAG
        }
        Algorithm::Ecdh(_) | Algorithm::Kdf(_) => ALLOW_KEY_AGREEMENT_FLAG,
        Algorithm::MlKem => ALLOW_DECRYPT_FLAG,
        Algorithm::Aes | Algorithm::XtsAes => ALLOW_ALL_USAGES,
    }
}

fn default_sym(alg: Algorithm) -> SymSettings {
    SymSettings {
        chaining_mode: ChainingMode::Cbc,
        message_block_length: if alg == Algorithm::XtsAes {
            DEFAULT_XTS_DATA_UNIT
        } else {
            0
        },
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Unmasks a record's key on the device and checks that it is `name`'s key
/// in its scope and matches the stored public key.
fn unmask_record(
    device: &Arc<Device>,
    algorithm: Algorithm,
    record: &KeyRecord,
    name: &str,
    machine: bool,
) -> KspResult<Material> {
    let session = &device.session;
    let material = match algorithm {
        Algorithm::Ecdsa(_) | Algorithm::Ecdh(_) => {
            Material::Ecc(EccMaterial::unmask(session, &record.masked)?)
        }
        Algorithm::Aes | Algorithm::XtsAes => Material::Aes(AesMaterial::unmask(
            session,
            AesFlavor::from_code(record.aes_flavor)?,
            &record.masked,
        )?),
        Algorithm::Hmac(_) => Material::Hmac(HmacMaterial::unmask(session, &record.masked)?),
        Algorithm::Rsa => Material::Rsa(RsaMaterial::unmask(session, &record.masked)?),
        Algorithm::MlDsa => Material::MlDsa(MlDsaMaterial::from_masked(
            session,
            &record.masked,
            &record.public,
        )?),
        Algorithm::MlKem => Material::MlKem(MlKemMaterial::from_masked(
            device,
            &record.masked,
            &record.public,
        )?),
        // Records name only algorithms `Algorithm::parse` knows.
        Algorithm::Kdf(_) => return Err(KspError::KeysetEntryBad),
    };
    // The device-authenticated label must name this key in this scope.
    let label = material.label();
    if !label.is_empty() && label != name_label(name, machine)? {
        tracing::error!("key record does not belong to the requested name");
        return Err(KspError::KeysetEntryBad);
    }
    // The stored public key must be the one the device derives.
    let public = material.public_bytes();
    if !record.public.is_empty() && record.public != public {
        tracing::error!("key record public key does not match its masked key");
        return Err(KspError::KeysetEntryBad);
    }
    Ok(material)
}

impl KeyObject {
    fn new(
        provider_id: u64,
        device: Arc<Device>,
        config: Arc<Config>,
        algorithm: Algorithm,
        name: Option<KeyName>,
        state: State,
    ) -> Self {
        Self {
            provider_id,
            device,
            config,
            algorithm,
            name,
            state: RwLock::new(state),
            use_context: RwLock::new(None),
            builtin: false,
        }
    }

    /// The partition unwrapping key, opened as `BUILTIN_UNWRAP_KEY_NAME`.
    /// Its public key wraps keys for `NCryptImportKey`; it cannot sign,
    /// decrypt, be exported in masked form or be deleted.
    pub fn builtin_unwrap(
        provider_id: u64,
        device: Arc<Device>,
        config: Arc<Config>,
    ) -> KspResult<Self> {
        let (private, _) = device.unwrapping_key()?;
        let ready = Ready {
            material: Arc::new(Material::Rsa(RsaMaterial::from_private(private)?)),
            export_policy: 0,
            key_usage: ALLOW_KEY_IMPORT_FLAG,
            sym: RwLock::new(default_sym(Algorithm::Rsa)),
        };
        let mut key = Self::new_ready(
            provider_id,
            device,
            config,
            Algorithm::Rsa,
            Some(KeyName {
                name: BUILTIN_UNWRAP_KEY_NAME.to_owned(),
                machine: false,
            }),
            ready,
        );
        key.builtin = true;
        Ok(key)
    }

    pub fn is_builtin(&self) -> bool {
        self.builtin
    }

    /// The capability policy for this key: its connection's session mode
    /// under the FIPS setting of the provider handle that opened or created
    /// it.
    pub fn policy(&self) -> Policy {
        self.device.policy(&self.config)
    }

    /// A key awaiting finalization (`NCryptCreatePersistedKey`).
    pub fn new_pending(
        provider_id: u64,
        device: Arc<Device>,
        config: Arc<Config>,
        algorithm: Algorithm,
        name: Option<KeyName>,
        overwrite: bool,
    ) -> KspResult<Self> {
        if !device.can_generate(&config, algorithm) {
            return Err(KspError::NotSupported);
        }
        if let Some(name) = &name {
            let store = KeyStore::open(&config, name.machine)?;
            if !overwrite && store.exists(&name.name)? {
                return Err(KspError::Exists);
            }
        }
        let pending = Pending {
            length: None,
            curve: algorithm.fixed_curve(),
            export_policy: 0,
            key_usage: None,
            sym: default_sym(algorithm),
            parameter_set: None,
            overwrite,
            import: None,
        };
        Ok(Self::new(
            provider_id,
            device,
            config,
            algorithm,
            name,
            State::Pending(pending),
        ))
    }

    /// A ready key (opened, imported or derived).
    pub fn new_ready(
        provider_id: u64,
        device: Arc<Device>,
        config: Arc<Config>,
        algorithm: Algorithm,
        name: Option<KeyName>,
        ready: Ready,
    ) -> Self {
        Self::new(
            provider_id,
            device,
            config,
            algorithm,
            name,
            State::Ready(Arc::new(ready)),
        )
    }

    /// The ready state, for operations.
    pub fn ready(&self) -> KspResult<Arc<Ready>> {
        match &*self.state.read() {
            State::Ready(ready) => Ok(Arc::clone(ready)),
            State::Pending(_) | State::Deleted => Err(KspError::BadKeyState),
        }
    }

    pub fn is_finalized(&self) -> bool {
        matches!(&*self.state.read(), State::Ready(_))
    }

    fn label(&self) -> KspResult<Vec<u8>> {
        match &self.name {
            Some(name) => name_label(&name.name, name.machine),
            None => Ok(Vec::new()),
        }
    }

    /// Generates or imports the key in the HSM and persists it if named.
    pub fn finalize(&self) -> KspResult<()> {
        let pending = match &*self.state.read() {
            State::Pending(p) => p.clone(),
            State::Ready(_) | State::Deleted => return Err(KspError::BadKeyState),
        };
        let label = self.label()?;
        let material = match &pending.import {
            Some(plain) => {
                let policy = self.policy();
                if !policy.can_import(self.algorithm) {
                    return Err(KspError::NotSupported);
                }
                let usage = pending
                    .key_usage
                    .unwrap_or_else(|| default_usage(self.algorithm));
                let gcm = pending.sym.chaining_mode == ChainingMode::Gcm;
                if gcm && !policy.supports_chaining(ChainingMode::Gcm) {
                    return Err(KspError::NotSupported);
                }
                import::import(
                    &self.device,
                    plain,
                    ImportUsage {
                        sign: usage & ALLOW_SIGNING_FLAG != 0,
                        decrypt: usage & ALLOW_DECRYPT_FLAG != 0,
                        gcm,
                    },
                    pending.curve.map(Curve::bits).or(pending.length),
                    &label,
                )?
            }
            None => self.generate(&pending, &label)?,
        };
        let ready = Ready {
            material: Arc::new(material),
            export_policy: pending.export_policy,
            key_usage: pending
                .key_usage
                .unwrap_or_else(|| default_usage(self.algorithm)),
            sym: RwLock::new(pending.sym),
        };
        if let Some(name) = &self.name {
            let store = KeyStore::open(&self.config, name.machine)?;
            store.save(&self.record(name, &ready)?, pending.overwrite)?;
            self.forget_cached(name);
        }
        let mut state = self.state.write();
        if !matches!(&*state, State::Pending(_)) {
            return Err(KspError::BadKeyState);
        }
        *state = State::Ready(Arc::new(ready));
        Ok(())
    }

    /// Generates a new key in the HSM from the pending properties.
    fn generate(&self, pending: &Pending, label: &[u8]) -> KspResult<Material> {
        let policy = self.policy();
        let session = &self.device.session;
        Ok(match self.algorithm {
            Algorithm::Ecdsa(_) | Algorithm::Ecdh(_) => {
                let curve = pending
                    .curve
                    .or_else(|| pending.length.and_then(Curve::from_bits))
                    .ok_or(KspError::InvalidParameter)?;
                let role = if matches!(self.algorithm, Algorithm::Ecdsa(_)) {
                    EccRole::Sign
                } else {
                    EccRole::Derive
                };
                Material::Ecc(EccMaterial::generate(session, curve, role, label)?)
            }
            Algorithm::Aes => {
                let bits = pending.length.unwrap_or(256);
                if ![128, 192, 256].contains(&bits) {
                    return Err(KspError::InvalidParameter);
                }
                let flavor = if pending.sym.chaining_mode == ChainingMode::Gcm {
                    if !policy.supports_chaining(ChainingMode::Gcm) || bits != aes::GCM_KEY_BITS {
                        return Err(KspError::NotSupported);
                    }
                    AesFlavor::Gcm
                } else {
                    AesFlavor::Plain
                };
                Material::Aes(AesMaterial::generate(session, flavor, bits, label)?)
            }
            Algorithm::XtsAes => {
                let bits = pending.length.unwrap_or(aes::XTS_KEY_BITS);
                if bits != aes::XTS_KEY_BITS {
                    return Err(KspError::InvalidParameter);
                }
                Material::Aes(AesMaterial::generate(session, AesFlavor::Xts, bits, label)?)
            }
            Algorithm::Hmac(hash) => Material::Hmac(HmacMaterial::generate(session, hash, label)?),
            Algorithm::MlDsa => {
                let set = pending
                    .parameter_set
                    .and_then(MlDsaSet::parse)
                    .ok_or(KspError::InvalidParameter)?;
                Material::MlDsa(MlDsaMaterial::generate(session, set)?)
            }
            Algorithm::MlKem => {
                let set = pending
                    .parameter_set
                    .and_then(MlKemSet::parse)
                    .ok_or(KspError::InvalidParameter)?;
                Material::MlKem(MlKemMaterial::generate(session, set)?)
            }
            // RSA keys enter only by import, key-derivation keys only from
            // key encapsulation.
            Algorithm::Rsa | Algorithm::Kdf(_) => {
                return Err(KspError::NotSupported);
            }
        })
    }

    /// A pending import (`NCryptImportKey`); finalization unwraps it into
    /// the HSM.
    pub fn new_import(
        provider_id: u64,
        device: Arc<Device>,
        config: Arc<Config>,
        plain: PlainKey,
        name: Option<KeyName>,
        overwrite: bool,
    ) -> KspResult<Self> {
        let algorithm = plain.algorithm();
        if !device.policy(&config).can_import(algorithm) {
            return Err(KspError::NotSupported);
        }
        if let Some(name) = &name {
            let store = KeyStore::open(&config, name.machine)?;
            if !overwrite && store.exists(&name.name)? {
                return Err(KspError::Exists);
            }
        }
        let pending = Pending {
            length: None,
            curve: algorithm.fixed_curve(),
            export_policy: 0,
            key_usage: None,
            sym: default_sym(algorithm),
            parameter_set: None,
            overwrite,
            import: Some(Arc::new(plain)),
        };
        Ok(Self::new(
            provider_id,
            device,
            config,
            algorithm,
            name,
            State::Pending(pending),
        ))
    }

    fn record(&self, name: &KeyName, ready: &Ready) -> KspResult<KeyRecord> {
        let sym = *ready.sym.read();
        let (aes_flavor, param) = match &*ready.material {
            Material::Aes(m) => (m.flavor().code(), m.bits),
            other => (0, other.bits()),
        };
        Ok(KeyRecord {
            name: name.name.clone(),
            algorithm: self.algorithm.name().to_owned(),
            mode: self.device.mode,
            export_policy: ready.export_policy,
            key_usage: ready.key_usage,
            aes_flavor,
            chaining_mode: sym.chaining_mode.name().to_owned(),
            message_block_length: sym.message_block_length,
            param,
            masked: ready.material.masked()?,
            public: ready.material.public_bytes(),
            created: now_unix(),
        })
    }

    /// Persists a ready, named key (an imported masked key).
    ///
    /// A masked blob may only be stored under the name its label binds (or
    /// under any name when it carries no label), so a backup restores to
    /// its own name.
    pub fn persist(&self, overwrite: bool) -> KspResult<()> {
        let name = self.name.as_ref().ok_or(KspError::Internal)?;
        let ready = self.ready()?;
        let label = ready.material.label();
        if !label.is_empty() && label != name_label(&name.name, name.machine)? {
            return Err(KspError::InvalidParameter);
        }
        KeyStore::open(&self.config, name.machine)?.save(&self.record(name, &ready)?, overwrite)?;
        self.forget_cached(name);
        Ok(())
    }

    /// Drops the cached material of `name`'s previous record (after an
    /// overwrite or delete), releasing its device key promptly.
    fn forget_cached(&self, name: &KeyName) {
        if let Ok(key) = cache::CacheKey::new(&self.device, name.machine, &name.name) {
            cache::forget(&key);
        }
    }

    /// Opens a persisted key.
    ///
    /// The record is read and checked on every open. Its masked key is
    /// unmasked and validated on the device once per connection while the
    /// record is unchanged (see [`cache`]).
    pub fn open(
        provider_id: u64,
        device: Arc<Device>,
        config: Arc<Config>,
        name: &str,
        machine: bool,
    ) -> KspResult<Self> {
        let store = KeyStore::open(&config, machine)?;
        let record = store.load(name)?;
        if record.mode != device.mode {
            tracing::warn!("key was created in a different HSM session mode");
            return Err(KspError::NotSupported);
        }
        let algorithm = Algorithm::parse(&record.algorithm).ok_or(KspError::KeysetEntryBad)?;
        if !device.supports(&config, algorithm) {
            return Err(KspError::NotSupported);
        }
        let cache_key = cache::CacheKey::new(&device, machine, name)?;
        let digest = cache::digest(&record)?;
        let material = match cache::get(&cache_key, &digest) {
            Some(material) => material,
            None => {
                let material = Arc::new(unmask_record(&device, algorithm, &record, name, machine)?);
                cache::insert(cache_key, digest, Arc::clone(&material));
                material
            }
        };
        let chaining_mode = ChainingMode::parse(&record.chaining_mode).unwrap_or(ChainingMode::Cbc);
        let ready = Ready {
            material,
            export_policy: record.export_policy,
            key_usage: record.key_usage,
            sym: RwLock::new(SymSettings {
                chaining_mode,
                message_block_length: record.message_block_length,
            }),
        };
        Ok(Self::new_ready(
            provider_id,
            device,
            config,
            algorithm,
            Some(KeyName {
                name: record.name,
                machine,
            }),
            ready,
        ))
    }

    /// Deletes the key, and its persisted record if any.
    pub fn delete(&self) -> KspResult<()> {
        if self.builtin {
            return Err(KspError::Permission);
        }
        if let Some(name) = &self.name {
            if self.is_finalized() {
                KeyStore::open(&self.config, name.machine)?.delete(&name.name)?;
                self.forget_cached(name);
            }
        }
        *self.state.write() = State::Deleted;
        Ok(())
    }

    /// `NCryptGetProperty` on a key.
    pub fn get_property(&self, property: &str, provider_handle: usize) -> KspResult<PropValue> {
        let alg = self.algorithm;
        let state = self.state.read();
        let (pending, ready) = match &*state {
            State::Pending(p) => (Some(p), None),
            State::Ready(r) => (None, Some(Arc::clone(r))),
            State::Deleted => return Err(KspError::BadKeyState),
        };
        let bits = || -> KspResult<u32> {
            match (&ready, pending) {
                (Some(r), _) => Ok(r.material.bits()),
                (None, Some(p)) => p
                    .import
                    .as_ref()
                    .and_then(|plain| plain.bits())
                    .or(p.curve.map(Curve::bits))
                    .or(p.length)
                    .or(match alg {
                        Algorithm::Aes => Some(256),
                        Algorithm::XtsAes => Some(512),
                        Algorithm::Hmac(h) => Some(HmacMaterial::bits(h)),
                        Algorithm::MlDsa => p
                            .parameter_set
                            .and_then(MlDsaSet::parse)
                            .map(MlDsaSet::strength_bits),
                        Algorithm::MlKem => p
                            .parameter_set
                            .and_then(MlKemSet::parse)
                            .map(MlKemSet::strength_bits),
                        _ => None,
                    })
                    .ok_or(KspError::PropertyNotFound),
                (None, None) => Err(KspError::BadKeyState),
            }
        };
        let sym = || match (&ready, pending) {
            (Some(r), _) => *r.sym.read(),
            (None, Some(p)) => p.sym,
            (None, None) => default_sym(alg),
        };
        let ecc = || match &ready {
            Some(r) => match &*r.material {
                Material::Ecc(m) => Some(m.curve),
                _ => None,
            },
            None => pending.and_then(|p| p.curve),
        };
        // The post-quantum parameter set: the key's, or the one requested.
        let parameter_set = || match (&ready, pending) {
            (Some(r), _) => match &*r.material {
                Material::MlDsa(m) => Some(m.set.name()),
                Material::MlKem(m) => Some(m.set.name()),
                _ => None,
            },
            (None, Some(p)) => p.parameter_set,
            (None, None) => None,
        };
        let is_sym = matches!(alg, Algorithm::Aes | Algorithm::XtsAes);
        let value = match property {
            PROP_ALGORITHM => PropValue::Str(alg.name().into()),
            PROP_ALGORITHM_GROUP => PropValue::Str(alg.group().into()),
            PROP_LENGTH => PropValue::U32(bits()?),
            PROP_LENGTHS => match alg {
                Algorithm::Aes => u32_struct(&[128, 256, 64, 256]),
                Algorithm::XtsAes => {
                    let b = aes::XTS_KEY_BITS;
                    u32_struct(&[b, b, 0, b])
                }
                Algorithm::Rsa => u32_struct(&[2048, 4096, 1024, 2048]),
                Algorithm::Ecdsa(None) | Algorithm::Ecdh(None) => u32_struct(&[256, 521, 0, 256]),
                Algorithm::Ecdsa(Some(c)) | Algorithm::Ecdh(Some(c)) => {
                    u32_struct(&[c.bits(), c.bits(), 0, c.bits()])
                }
                Algorithm::Hmac(h) => {
                    let b = HmacMaterial::bits(h);
                    u32_struct(&[b, b, 0, b])
                }
                Algorithm::MlDsa | Algorithm::MlKem | Algorithm::Kdf(_) => {
                    return Err(KspError::NotSupported);
                }
            },
            PROP_BLOCK_LENGTH if is_sym => PropValue::U32(aes::BLOCK as u32),
            PROP_CHAINING_MODE if alg == Algorithm::Aes => {
                PropValue::Str(sym().chaining_mode.name().into())
            }
            PROP_CHAINING_MODE if alg == Algorithm::XtsAes => PropValue::Str(CHAIN_MODE_NA.into()),
            PROP_MESSAGE_BLOCK_LENGTH if alg == Algorithm::XtsAes => {
                PropValue::U32(sym().message_block_length)
            }
            PROP_AUTH_TAG_LENGTH if alg == Algorithm::Aes => {
                let tag = aes::GCM_TAG_LEN as u32;
                u32_struct(&[tag, tag, 0])
            }
            PROP_ECC_CURVE_NAME if alg.is_ecc() => {
                PropValue::Str(ecc().ok_or(KspError::PropertyNotFound)?.cng_name().into())
            }
            PROP_PUBLIC_LENGTH if alg.is_asymmetric() => PropValue::U32(bits()?),
            PROP_SIGNATURE_LENGTH => match alg {
                Algorithm::Ecdsa(_) => {
                    PropValue::U32(ecc().ok_or(KspError::PropertyNotFound)?.signature_len() as u32)
                }
                Algorithm::Hmac(h) => PropValue::U32(h.tag_len() as u32),
                Algorithm::Rsa => PropValue::U32(bits()?.div_ceil(8)),
                Algorithm::MlDsa => PropValue::U32(
                    parameter_set()
                        .and_then(MlDsaSet::parse)
                        .ok_or(KspError::PropertyNotFound)?
                        .signature_len() as u32,
                ),
                _ => return Err(KspError::NotSupported),
            },
            PROP_PARAMETER_SET_NAME if matches!(alg, Algorithm::MlDsa | Algorithm::MlKem) => {
                PropValue::Str(parameter_set().ok_or(KspError::PropertyNotFound)?.into())
            }
            // Shared secrets are returned masked, in a `TsraMaskedKeyBlob`.
            PROP_KEM_SHARED_SECRET_LENGTH if alg == Algorithm::MlKem => {
                PropValue::U32(mlkem::secret_blob_len() as u32)
            }
            PROP_KEM_CIPHERTEXT_LENGTH if alg == Algorithm::MlKem => PropValue::U32(
                parameter_set()
                    .and_then(MlKemSet::parse)
                    .ok_or(KspError::PropertyNotFound)?
                    .ciphertext_len() as u32,
            ),
            PROP_EXPORT_POLICY => PropValue::U32(match (&ready, pending) {
                (Some(r), _) => r.export_policy,
                (None, Some(p)) => p.export_policy,
                (None, None) => 0,
            }),
            PROP_KEY_USAGE => PropValue::U32(match (&ready, pending) {
                (Some(r), _) => r.key_usage,
                (None, Some(p)) => p.key_usage.unwrap_or_else(|| default_usage(alg)),
                (None, None) => 0,
            }),
            PROP_KEY_TYPE => PropValue::U32(match &self.name {
                Some(name) if name.machine => KEY_TYPE_MACHINE,
                _ => 0,
            }),
            PROP_NAME => PropValue::Str(
                self.name
                    .as_ref()
                    .map(|n| n.name.clone())
                    .ok_or(KspError::PropertyNotFound)?,
            ),
            PROP_UNIQUE_NAME => {
                let name = self.name.as_ref().ok_or(KspError::PropertyNotFound)?;
                if self.builtin {
                    PropValue::Str(name.name.clone())
                } else {
                    PropValue::Str(KeyStore::unique_name(&name.name, name.machine)?)
                }
            }
            PROP_PROVIDER_HANDLE => PropValue::Usize(provider_handle),
            PROP_IMPL_TYPE => PropValue::U32(IMPL_HARDWARE_FLAG),
            PROP_USE_CONTEXT => PropValue::Str(
                self.use_context
                    .read()
                    .clone()
                    .ok_or(KspError::PropertyNotFound)?,
            ),
            _ => return Err(KspError::NotSupported),
        };
        Ok(value)
    }

    /// `NCryptSetProperty` on a key.
    pub fn set_property(&self, property: &str, input: &[u8]) -> KspResult<()> {
        let alg = self.algorithm;
        let mut state = self.state.write();
        match property {
            PROP_USE_CONTEXT => {
                *self.use_context.write() = Some(decode_str(input)?);
                return Ok(());
            }
            // No UI is ever shown; the handle is accepted and ignored.
            PROP_WINDOW_HANDLE => return Ok(()),
            _ => {}
        }
        match &mut *state {
            State::Deleted => Err(KspError::BadKeyState),
            State::Ready(ready) => match property {
                PROP_CHAINING_MODE if alg == Algorithm::Aes => {
                    let mode = ChainingMode::parse(&decode_str(input)?)
                        .ok_or(KspError::InvalidParameter)?;
                    let flavor = match &*ready.material {
                        Material::Aes(m) => m.flavor(),
                        _ => return Err(KspError::Internal),
                    };
                    // The HSM key flavour fixes GCM vs the other modes.
                    if (mode == ChainingMode::Gcm) != (flavor == AesFlavor::Gcm) {
                        return Err(KspError::NotSupported);
                    }
                    if !self.policy().supports_chaining(mode) {
                        return Err(KspError::NotSupported);
                    }
                    ready.sym.write().chaining_mode = mode;
                    Ok(())
                }
                PROP_MESSAGE_BLOCK_LENGTH if alg == Algorithm::XtsAes => {
                    let unit = decode_u32(input)?;
                    validate_xts_unit(unit)?;
                    ready.sym.write().message_block_length = unit;
                    Ok(())
                }
                PROP_EXPORT_POLICY
                | PROP_KEY_USAGE
                | PROP_LENGTH
                | PROP_ECC_CURVE_NAME
                | PROP_PARAMETER_SET_NAME => Err(KspError::BadKeyState),
                _ => Err(KspError::NotSupported),
            },
            State::Pending(pending) => match property {
                PROP_LENGTH => {
                    let length = decode_u32(input)?;
                    if let Some(curve) = alg.fixed_curve() {
                        if length != curve.bits() {
                            return Err(KspError::InvalidParameter);
                        }
                    }
                    // An import's material fixes its size.
                    let imported = pending.import.as_ref().and_then(|p| p.bits());
                    if imported.is_some_and(|bits| bits != length) {
                        return Err(KspError::InvalidParameter);
                    }
                    pending.length = Some(length);
                    Ok(())
                }
                PROP_ECC_CURVE_NAME if alg.is_ecc() => {
                    let curve =
                        Curve::from_cng_name(&decode_str(input)?).ok_or(KspError::NotSupported)?;
                    if alg.fixed_curve().is_some_and(|c| c != curve) {
                        return Err(KspError::InvalidParameter);
                    }
                    let imported = pending.import.as_ref().and_then(|p| p.bits());
                    if imported.is_some_and(|bits| bits != curve.bits()) {
                        return Err(KspError::InvalidParameter);
                    }
                    pending.curve = Some(curve);
                    Ok(())
                }
                PROP_EXPORT_POLICY => {
                    let policy = decode_u32(input)?;
                    if policy & (ALLOW_PLAINTEXT_EXPORT_FLAG | ALLOW_PLAINTEXT_ARCHIVING_FLAG) != 0
                    {
                        // HSM keys never leave the device in plaintext.
                        return Err(KspError::NotSupported);
                    }
                    if policy & !(ALLOW_EXPORT_FLAG | ALLOW_ARCHIVING_FLAG) != 0 {
                        return Err(KspError::InvalidParameter);
                    }
                    pending.export_policy = policy;
                    Ok(())
                }
                PROP_KEY_USAGE => {
                    let usage = decode_u32(input)?;
                    if usage == 0 || usage & !ALLOW_ALL_USAGES != 0 {
                        return Err(KspError::InvalidParameter);
                    }
                    // HSM RSA keys sign or decrypt, never both.
                    let both = ALLOW_SIGNING_FLAG | ALLOW_DECRYPT_FLAG;
                    if alg == Algorithm::Rsa && usage & both == both {
                        return Err(KspError::InvalidParameter);
                    }
                    pending.key_usage = Some(usage);
                    Ok(())
                }
                PROP_CHAINING_MODE if alg == Algorithm::Aes => {
                    let mode = ChainingMode::parse(&decode_str(input)?)
                        .ok_or(KspError::InvalidParameter)?;
                    if !self.policy().supports_chaining(mode) {
                        return Err(KspError::NotSupported);
                    }
                    pending.sym.chaining_mode = mode;
                    Ok(())
                }
                PROP_MESSAGE_BLOCK_LENGTH if alg == Algorithm::XtsAes => {
                    let unit = decode_u32(input)?;
                    validate_xts_unit(unit)?;
                    pending.sym.message_block_length = unit;
                    Ok(())
                }
                PROP_PARAMETER_SET_NAME if alg == Algorithm::MlDsa => {
                    let set =
                        MlDsaSet::parse(&decode_str(input)?).ok_or(KspError::InvalidParameter)?;
                    pending.parameter_set = Some(set.name());
                    Ok(())
                }
                PROP_PARAMETER_SET_NAME if alg == Algorithm::MlKem => {
                    let set =
                        MlKemSet::parse(&decode_str(input)?).ok_or(KspError::InvalidParameter)?;
                    pending.parameter_set = Some(set.name());
                    Ok(())
                }
                _ => Err(KspError::NotSupported),
            },
        }
    }
}

fn validate_xts_unit(unit: u32) -> KspResult<()> {
    if unit == 0 || !unit.is_multiple_of(aes::BLOCK as u32) || unit > MAX_XTS_DATA_UNIT {
        return Err(KspError::InvalidParameter);
    }
    Ok(())
}

/// Checks that `ready` allows `flag` (an `NCRYPT_ALLOW_*_FLAG`).
pub fn require_usage(ready: &Ready, flag: u32) -> KspResult<()> {
    if ready.key_usage & flag == 0 {
        return Err(KspError::Permission);
    }
    Ok(())
}
