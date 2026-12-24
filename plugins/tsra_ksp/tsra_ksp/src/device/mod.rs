// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The HSM connection shared by every provider handle in the process.
//!
//! One partition handle and one session serve the whole process: SDK
//! partitions and sessions are thread-safe, so concurrent NCrypt calls share
//! them without a provider-level lock, and a process never consumes more
//! than one device session. The connection is opened lazily on first use
//! and replaced when an installed configuration changes. Settings read from
//! the registry keep the connection until the process restarts, so the
//! connection holds no policy: each provider handle applies the FIPS setting
//! it read when it was opened.

mod ex;
mod legacy;
mod storage;

use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use parking_lot::Mutex;
use tsra_api::*;

pub use self::ex::EX_MIN_API_REV;
pub use self::legacy::LEGACY_API_REV;
use crate::algorithms::Algorithm;
use crate::algorithms::Kdf;
use crate::algorithms::Policy;
use crate::algorithms::SessionMode;
use crate::config::Config;
use crate::config::ModePreference;
use crate::error::KspError;
use crate::error::KspResult;
use crate::keys::derive::KdfInput;

/// An open HSM partition and session.
pub struct Device {
    /// Unique per connection in this process (never reused).
    pub id: u64,
    pub mode: SessionMode,
    pub partition: HsmPartition,
    pub session: HsmSession,
    pub path: String,
    generation: u64,
    unwrapping: OnceLock<(HsmRsaPrivateKey, HsmRsaPublicKey)>,
    kdf_input: OnceLock<KdfInput>,
    kem_derivable: OnceLock<bool>,
}

impl Device {
    /// The capability policy for this connection under `config`, the
    /// configuration of the provider handle asking.
    pub fn policy(&self, config: &Config) -> Policy {
        Policy {
            mode: self.mode,
            fips: config.fips,
        }
    }

    /// Whether keys of `alg` can be used on this connection under `config`:
    /// the policy's answer and, for ML-KEM, whether the firmware's shared
    /// secrets derive keys.
    pub fn supports(&self, config: &Config, alg: Algorithm) -> bool {
        self.policy(config).supports(alg) && (alg != Algorithm::MlKem || self.kem_derivable())
    }

    /// Whether keys of `alg` can be generated on this connection under
    /// `config`.
    pub fn can_generate(&self, config: &Config, alg: Algorithm) -> bool {
        self.policy(config).can_generate(alg) && (alg != Algorithm::MlKem || self.kem_derivable())
    }

    /// Whether ML-KEM shared secrets derive keys, probed once per EX
    /// connection: firmware with known issue 2.2 masks them under the seed
    /// kind of the key that produced them, which no KDF accepts. A failed
    /// probe counts as no and is retried on the next call.
    pub fn kem_derivable(&self) -> bool {
        if self.mode != SessionMode::Ex {
            return false;
        }
        if let Some(derivable) = self.kem_derivable.get() {
            return *derivable;
        }
        match crate::keys::mlkem::probe(&self.session) {
            Ok(derivable) => {
                tracing::info!(derivable, "ML-KEM shared secrets probed");
                *self.kem_derivable.get_or_init(|| derivable)
            }
            Err(err) => {
                tracing::warn!(?err, "ML-KEM shared secret probe failed");
                false
            }
        }
    }

    /// The input the HSM KDFs read, probed once per connection; a failed
    /// probe is retried on the next call.
    pub fn kdf_input(&self) -> KspResult<KdfInput> {
        if let Some(input) = self.kdf_input.get() {
            return Ok(*input);
        }
        let input = crate::keys::derive::probe(self)?;
        tracing::info!(input = input.name(), "HSM KDF input probed");
        Ok(*self.kdf_input.get_or_init(|| input))
    }

    /// Whether `kdf` in the HSM reads the standard big-endian Z; a failed
    /// probe counts as no.
    pub fn standard_z(&self, kdf: Kdf) -> bool {
        match self.kdf_input() {
            Ok(input) => input.standard(kdf),
            Err(err) => {
                tracing::warn!(?err, "HSM KDF input probe failed");
                false
            }
        }
    }

    /// The partition RSA unwrapping key, fetched once per connection.
    pub fn unwrapping_key(&self) -> KspResult<(HsmRsaPrivateKey, HsmRsaPublicKey)> {
        if let Some(pair) = self.unwrapping.get() {
            return Ok(pair.clone());
        }
        let private = HsmKeyPropsBuilder::default()
            .class(HsmKeyClass::Private)
            .key_kind(HsmKeyKind::Rsa)
            .bits(UNWRAPPING_KEY_BITS)
            .can_unwrap(true)
            .build()?;
        let public = HsmKeyPropsBuilder::default()
            .class(HsmKeyClass::Public)
            .key_kind(HsmKeyKind::Rsa)
            .bits(UNWRAPPING_KEY_BITS)
            .can_wrap(true)
            .build()?;
        let pair = HsmKeyManager::generate_key_pair(
            &self.session,
            &mut HsmRsaKeyUnwrappingKeyGenAlgo::default(),
            private,
            public,
        )?;
        Ok(self.unwrapping.get_or_init(|| pair).clone())
    }
}

/// The HSM's RSA unwrapping keys are 2048-bit.
const UNWRAPPING_KEY_BITS: u32 = 2048;

static DEVICE: Mutex<Option<Arc<Device>>> = Mutex::new(None);
static NEXT_DEVICE_ID: AtomicU64 = AtomicU64::new(1);

/// Returns the process-wide device connection, opening it if needed.
pub fn get(config: &Config) -> KspResult<Arc<Device>> {
    let (device, replaced) = {
        let mut slot = DEVICE.lock();
        if let Some(device) = slot.as_ref() {
            if device.generation == config.generation {
                return Ok(Arc::clone(device));
            }
        }
        let device = Arc::new(open(config)?);
        let replaced = slot.replace(Arc::clone(&device));
        (device, replaced)
    };
    // Outside the lock: dropping cached keys may reach the device.
    if let Some(old) = replaced {
        crate::keys::cache::forget_device(old.id);
    }
    Ok(device)
}

/// Drops the cached connection unconditionally.
pub fn reset() {
    let old = DEVICE.lock().take();
    if let Some(old) = old {
        crate::keys::cache::forget_device(old.id);
    }
}

fn select_mode(config: &Config, min: HsmApiRev, max: HsmApiRev) -> KspResult<SessionMode> {
    let legacy_ok = min <= LEGACY_API_REV && LEGACY_API_REV <= max;
    let ex_ok = config.ex.is_some() && max >= EX_MIN_API_REV;
    match config.mode {
        ModePreference::Legacy if legacy_ok => Ok(SessionMode::Legacy),
        ModePreference::Ex if ex_ok => Ok(SessionMode::Ex),
        ModePreference::Auto if ex_ok => Ok(SessionMode::Ex),
        ModePreference::Auto if legacy_ok => Ok(SessionMode::Legacy),
        _ => Err(KspError::DeviceNotReady),
    }
}

fn open(config: &Config) -> KspResult<Device> {
    let partitions = HsmPartitionManager::partition_info_list();
    let info = match &config.device_path {
        Some(path) => partitions.into_iter().find(|p| &p.path == path),
        None => partitions.into_iter().find(|p| p.api_rev_range.is_some()),
    }
    .ok_or(KspError::DeviceNotFound)?;
    let range = info.api_rev_range.ok_or(KspError::DeviceNotReady)?;
    let mode = select_mode(config, range.min(), range.max())?;
    let (api_rev, (partition, session)) = match mode {
        SessionMode::Legacy => (LEGACY_API_REV, legacy::open(config, &info.path)?),
        SessionMode::Ex => (range.max(), ex::open(config, &info.path, range.max())?),
    };
    tracing::info!(path = %info.path, mode = mode.name(), ?api_rev, "HSM session opened");
    Ok(Device {
        id: NEXT_DEVICE_ID.fetch_add(1, Ordering::Relaxed),
        mode,
        partition,
        session,
        path: info.path,
        generation: config.generation,
        unwrapping: OnceLock::new(),
        kdf_input: OnceLock::new(),
        kem_derivable: OnceLock::new(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::config::ExConfig;
    use crate::config::LegacyConfig;
    use crate::config::LegacyProvisioning;
    use crate::config::SecretSource;
    use crate::win::OwnerPolicy;

    fn config(mode: ModePreference, ex: bool) -> Config {
        Config {
            mode,
            device_path: None,
            state_dir: PathBuf::from(r"C:\unused"),
            user_key_dir: None,
            machine_dir_owner: OwnerPolicy::SystemOrAdministrators,
            fips: false,
            legacy: LegacyConfig {
                provisioning: LegacyProvisioning::Tpm,
                credentials: None,
            },
            ex: ex.then(|| ExConfig {
                root_spki_sha384: [0; 48],
                psk: SecretSource::Inline(Default::default()),
                crypto_officer: false,
            }),
            generation: 0,
        }
    }

    const V1_0: HsmApiRev = HsmApiRev { major: 1, minor: 0 };
    const V1_1: HsmApiRev = HsmApiRev { major: 1, minor: 1 };
    const V2_0: HsmApiRev = HsmApiRev { major: 2, minor: 0 };

    #[test]
    fn auto_prefers_ex_only_when_configured() {
        let auto_ex = config(ModePreference::Auto, true);
        let auto = config(ModePreference::Auto, false);
        assert_eq!(select_mode(&auto_ex, V1_0, V1_1), Ok(SessionMode::Ex));
        assert_eq!(select_mode(&auto, V1_0, V1_1), Ok(SessionMode::Legacy));
        assert_eq!(select_mode(&auto_ex, V1_0, V1_0), Ok(SessionMode::Legacy));
        assert_eq!(
            select_mode(&auto, V2_0, V2_0),
            Err(KspError::DeviceNotReady),
            "an EX-only device needs EX configuration"
        );
    }

    #[test]
    fn forced_modes_require_device_support() {
        assert_eq!(
            select_mode(&config(ModePreference::Legacy, true), V2_0, V2_0),
            Err(KspError::DeviceNotReady)
        );
        assert_eq!(
            select_mode(&config(ModePreference::Ex, false), V1_0, V1_1),
            Err(KspError::DeviceNotReady)
        );
        assert_eq!(
            select_mode(&config(ModePreference::Ex, true), V1_0, V2_0),
            Ok(SessionMode::Ex)
        );
    }
}
