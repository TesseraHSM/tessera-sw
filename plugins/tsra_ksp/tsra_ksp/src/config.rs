// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Provider configuration.
//!
//! Production configuration is read from `HKLM\SOFTWARE\Microsoft\Tessera\KSP`
//! (writable by administrators only) and never from the environment of the
//! calling process. Secrets are referenced by source and loaded only when a
//! device session is opened:
//!
//! | Value                 | Type      | Meaning                                       |
//! |-----------------------|-----------|-----------------------------------------------|
//! | `Mode`                | REG_SZ    | `Auto` (default), `Legacy` or `EX`            |
//! | `DevicePath`          | REG_SZ    | Partition path; default: first partition      |
//! | `StateDirectory`      | REG_SZ    | Default `%ProgramData%\Microsoft\Tessera\KSP` |
//! | `FipsPolicy`          | REG_SZ    | `Auto` (follow Windows policy), `On`, `Off`   |
//! | `LegacyProvisioning`  | REG_SZ    | `Tpm` (default) or `Caller`                   |
//! | `OwnerBackupKeyFile`  | REG_SZ    | Protected OBK file (`Caller` only)            |
//! | `PotaKeyFile`         | REG_SZ    | Protected POTA PKCS#8 key (`Caller` only)     |
//! | `ExRootSpkiSha384`    | REG_BINARY| Pinned SHA-384 of the device root SPKI        |
//! | `ExUserPskFile`       | REG_SZ    | Protected Crypto User PSK file                |
//!
//! Tests replace the whole configuration in-process through
//! [`crate::testing`]; that Rust API is not reachable through the DLL's C
//! exports.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use parking_lot::RwLock;
use zeroize::Zeroizing;

use crate::error::KspError;
use crate::error::KspResult;
use crate::win;
use crate::win::OwnerPolicy;

/// Which HSM session mode to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModePreference {
    /// EX when configured and offered by the device, else legacy.
    Auto,
    Legacy,
    Ex,
}

/// Where a secret comes from.
#[derive(Clone)]
pub enum SecretSource {
    /// Held in memory (tests and the admin tool).
    Inline(Zeroizing<Vec<u8>>),
    /// A file protected with [`win::protect`].
    ProtectedFile(PathBuf),
}

impl SecretSource {
    /// Loads the secret.
    pub fn load(&self) -> KspResult<Zeroizing<Vec<u8>>> {
        match self {
            SecretSource::Inline(bytes) => Ok(bytes.clone()),
            SecretSource::ProtectedFile(path) => {
                let blob = win::read_regular_file(path).map_err(|_| KspError::DeviceNotReady)?;
                win::unprotect(&blob)
            }
        }
    }
}

impl std::fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretSource::Inline(_) => f.write_str("Inline(<redacted>)"),
            SecretSource::ProtectedFile(path) => write!(f, "ProtectedFile({})", path.display()),
        }
    }
}

/// How a legacy (API 1.0) partition is provisioned.
#[derive(Clone, Debug)]
pub enum LegacyProvisioning {
    /// Owner backup key and POTA endorsement from the platform TPM.
    Tpm,
    /// Caller-held owner backup key and POTA private key (PKCS#8 DER).
    Caller {
        obk: SecretSource,
        pota_private_key: SecretSource,
    },
}

/// Legacy (API 1.0) settings.
#[derive(Clone, Debug)]
pub struct LegacyConfig {
    pub provisioning: LegacyProvisioning,
    /// A fixed 32-byte `id || pin` credential; `None` uses the one in the
    /// state directory, generating it on first provisioning.
    pub credentials: Option<SecretSource>,
}

/// EX (API 1.1+) settings.
#[derive(Clone, Debug)]
pub struct ExConfig {
    /// SHA-384 of the trusted device root's SubjectPublicKeyInfo.
    pub root_spki_sha384: [u8; 48],
    /// The 32-byte PSK of the session role.
    pub psk: SecretSource,
    /// Session role; the provider itself always uses Crypto User.
    pub crypto_officer: bool,
}

/// Effective provider configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub mode: ModePreference,
    pub device_path: Option<String>,
    /// Machine state: credentials, resiliency data, machine keys.
    pub state_dir: PathBuf,
    /// Directory for per-user keys; `None` uses the user's LocalAppData.
    pub user_key_dir: Option<PathBuf>,
    /// Owner accepted for existing machine directories.
    pub machine_dir_owner: OwnerPolicy,
    pub fips: bool,
    pub legacy: LegacyConfig,
    pub ex: Option<ExConfig>,
    /// Changes whenever a different configuration is installed.
    pub generation: u64,
}

impl Config {
    /// Directory holding machine-scope keys.
    pub fn machine_key_dir(&self) -> PathBuf {
        self.state_dir.join("Keys")
    }

    /// Directory holding SDK resiliency data.
    pub fn resiliency_dir(&self) -> PathBuf {
        self.state_dir.join("Resiliency")
    }

    /// DACL for machine state directories (credentials, resiliency data).
    ///
    /// Production restricts them to SYSTEM and Administrators; a
    /// configuration that accepts user-owned state (development and tests)
    /// grants the creating user instead.
    pub fn machine_state_sddl(&self) -> &'static str {
        match self.machine_dir_owner {
            OwnerPolicy::SystemOrAdministrators => win::MACHINE_STATE_SDDL,
            OwnerPolicy::SystemAdministratorsOrCurrentUser => win::USER_SDDL,
        }
    }

    /// DACL for the machine key directory.
    pub fn machine_keys_sddl(&self) -> &'static str {
        match self.machine_dir_owner {
            OwnerPolicy::SystemOrAdministrators => win::MACHINE_KEYS_SDDL,
            OwnerPolicy::SystemAdministratorsOrCurrentUser => win::USER_SDDL,
        }
    }

    /// Directory holding the calling user's keys.
    pub fn user_key_dir(&self) -> KspResult<PathBuf> {
        match &self.user_key_dir {
            Some(dir) => Ok(dir.clone()),
            None => Ok(win::local_app_data_dir()?
                .join("Microsoft")
                .join("Tessera")
                .join("KSP")
                .join("Keys")),
        }
    }
}

static OVERRIDE: RwLock<Option<Arc<Config>>> = RwLock::new(None);
static GENERATION: AtomicU64 = AtomicU64::new(1);

/// Default Crypto User PSK file name, in the machine state directory.
pub const USER_PSK_FILE: &str = "ex-user-psk.bin";

/// Returns the configuration in effect.
pub fn current() -> KspResult<Arc<Config>> {
    if let Some(config) = OVERRIDE.read().clone() {
        return Ok(config);
    }
    from_registry().map(Arc::new)
}

/// Installs (or clears) an in-process configuration override.
pub fn set_override(config: Option<Config>) {
    let config = config.map(|mut c| {
        c.generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
        Arc::new(c)
    });
    *OVERRIDE.write() = config;
}

/// Changes the installed override in place, keeping its generation, as
/// editing the registry does: the process keeps its device connection.
pub fn edit_override(edit: impl FnOnce(&mut Config)) {
    let mut slot = OVERRIDE.write();
    if let Some(current) = slot.as_ref() {
        let mut config = Config::clone(current);
        edit(&mut config);
        *slot = Some(Arc::new(config));
    }
}

fn parse_mode(value: Option<String>) -> KspResult<ModePreference> {
    match value.as_deref() {
        None => Ok(ModePreference::Auto),
        Some(v) if v.eq_ignore_ascii_case("Auto") => Ok(ModePreference::Auto),
        Some(v) if v.eq_ignore_ascii_case("Legacy") => Ok(ModePreference::Legacy),
        Some(v) if v.eq_ignore_ascii_case("EX") => Ok(ModePreference::Ex),
        Some(_) => Err(KspError::DeviceNotReady),
    }
}

fn parse_fips(value: Option<String>, windows_policy: bool) -> KspResult<bool> {
    match value.as_deref() {
        None => Ok(windows_policy),
        Some(v) if v.eq_ignore_ascii_case("Auto") => Ok(windows_policy),
        Some(v) if v.eq_ignore_ascii_case("On") => Ok(true),
        // The Windows FIPS policy cannot be weakened by provider settings.
        Some(v) if v.eq_ignore_ascii_case("Off") => Ok(windows_policy),
        Some(_) => Err(KspError::DeviceNotReady),
    }
}

fn from_registry() -> KspResult<Config> {
    let key = win::CONFIG_KEY;
    let mode = parse_mode(win::reg_string(key, "Mode")?)?;
    let state_dir = match win::reg_string(key, "StateDirectory")? {
        Some(dir) => PathBuf::from(dir),
        None => win::program_data_dir()?
            .join("Microsoft")
            .join("Tessera")
            .join("KSP"),
    };
    if !state_dir.is_absolute() {
        return Err(KspError::DeviceNotReady);
    }
    let fips = parse_fips(
        win::reg_string(key, "FipsPolicy")?,
        win::windows_fips_policy_enabled(),
    )?;
    let provisioning = match win::reg_string(key, "LegacyProvisioning")?.as_deref() {
        None => LegacyProvisioning::Tpm,
        Some(v) if v.eq_ignore_ascii_case("Tpm") => LegacyProvisioning::Tpm,
        Some(v) if v.eq_ignore_ascii_case("Caller") => {
            let obk =
                win::reg_string(key, "OwnerBackupKeyFile")?.ok_or(KspError::DeviceNotReady)?;
            let pota = win::reg_string(key, "PotaKeyFile")?.ok_or(KspError::DeviceNotReady)?;
            LegacyProvisioning::Caller {
                obk: SecretSource::ProtectedFile(obk.into()),
                pota_private_key: SecretSource::ProtectedFile(pota.into()),
            }
        }
        Some(_) => return Err(KspError::DeviceNotReady),
    };
    let ex = match win::reg_binary(key, "ExRootSpkiSha384")? {
        Some(root) => {
            let root_spki_sha384: [u8; 48] =
                root.try_into().map_err(|_| KspError::DeviceNotReady)?;
            let psk = win::reg_string(key, "ExUserPskFile")?
                .map(PathBuf::from)
                .unwrap_or_else(|| state_dir.join(USER_PSK_FILE));
            Some(ExConfig {
                root_spki_sha384,
                psk: SecretSource::ProtectedFile(psk),
                crypto_officer: false,
            })
        }
        None => None,
    };
    Ok(Config {
        mode,
        device_path: win::reg_string(key, "DevicePath")?,
        state_dir,
        user_key_dir: None,
        machine_dir_owner: OwnerPolicy::SystemOrAdministrators,
        fips,
        legacy: LegacyConfig {
            provisioning,
            credentials: None,
        },
        ex,
        generation: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_and_fips_parsing() {
        assert_eq!(parse_mode(None), Ok(ModePreference::Auto));
        assert_eq!(parse_mode(Some("ex".into())), Ok(ModePreference::Ex));
        assert_eq!(
            parse_mode(Some("LEGACY".into())),
            Ok(ModePreference::Legacy)
        );
        assert!(parse_mode(Some("fast".into())).is_err());
        assert_eq!(parse_fips(None, true), Ok(true));
        assert_eq!(parse_fips(Some("On".into()), false), Ok(true));
        assert_eq!(
            parse_fips(Some("Off".into()), true),
            Ok(true),
            "provider settings cannot weaken the Windows FIPS policy"
        );
        assert_eq!(parse_fips(Some("Off".into()), false), Ok(false));
        assert!(parse_fips(Some("maybe".into()), false).is_err());
    }

    #[test]
    fn secret_source_debug_redacts_inline_secrets() {
        let src = SecretSource::Inline(Zeroizing::new(b"top secret".to_vec()));
        let text = format!("{src:?}");
        assert!(!text.contains("top secret"));
        assert_eq!(src.load().expect("load").as_slice(), b"top secret");
    }
}
