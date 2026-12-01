// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! In-process hooks for the provider's test suites.
//!
//! These are Rust functions of the `rlib`; a `cdylib` exports only its
//! `#[no_mangle]` C entry points, so nothing here is reachable through the
//! installed DLL.

use std::path::PathBuf;

use zeroize::Zeroizing;

pub use crate::cng::PROVIDER_NAME;
use crate::config;
use crate::config::Config;
use crate::config::ExConfig;
use crate::config::LegacyConfig;
use crate::config::LegacyProvisioning;
use crate::config::ModePreference;
use crate::config::SecretSource;
use crate::ffi::alloc;
pub use crate::ffi::table::FUNCTION_TABLE;
pub use crate::ffi::table::KeyStorageFunctionTable;
use crate::ops;
use crate::win::OwnerPolicy;

/// Session mode a test runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestMode {
    Legacy,
    Ex,
}

/// EX (API 1.1+) session settings for a test.
#[derive(Clone)]
pub struct TestEx {
    pub root_spki_sha384: [u8; 48],
    pub psk: [u8; tsra_api::PSK_LEN],
    /// A protected PSK file (as `tsra_ksp_admin` writes it) to load instead
    /// of `psk`.
    pub psk_file: Option<PathBuf>,
    pub crypto_officer: bool,
}

/// A complete in-process configuration.
#[derive(Clone)]
pub struct TestConfig {
    pub mode: TestMode,
    /// The partition to use; `None` takes the first one (simulator runs).
    pub device_path: Option<String>,
    /// Machine state directory (credentials, resiliency data, machine keys).
    pub state_dir: PathBuf,
    /// Per-user key directory.
    pub user_key_dir: PathBuf,
    pub fips: bool,
    /// 48-byte owner backup key (legacy provisioning).
    pub legacy_obk: Vec<u8>,
    /// POTA private key, PKCS#8 DER (legacy provisioning).
    pub legacy_pota_private_key: Vec<u8>,
    /// 32-byte `id || pin` credential (legacy sessions).
    pub legacy_credentials: Vec<u8>,
    pub ex: Option<TestEx>,
}

/// Installs `test` as the provider configuration for this process.
pub fn install(test: TestConfig) {
    let config = Config {
        mode: match test.mode {
            TestMode::Legacy => ModePreference::Legacy,
            TestMode::Ex => ModePreference::Ex,
        },
        device_path: test.device_path,
        state_dir: test.state_dir,
        user_key_dir: Some(test.user_key_dir),
        machine_dir_owner: OwnerPolicy::SystemAdministratorsOrCurrentUser,
        fips: test.fips,
        legacy: LegacyConfig {
            provisioning: LegacyProvisioning::Caller {
                obk: SecretSource::Inline(Zeroizing::new(test.legacy_obk)),
                pota_private_key: SecretSource::Inline(Zeroizing::new(
                    test.legacy_pota_private_key,
                )),
            },
            credentials: Some(SecretSource::Inline(Zeroizing::new(
                test.legacy_credentials,
            ))),
        },
        ex: test.ex.map(|ex| ExConfig {
            root_spki_sha384: ex.root_spki_sha384,
            psk: match ex.psk_file {
                Some(path) => SecretSource::ProtectedFile(path),
                None => SecretSource::Inline(Zeroizing::new(ex.psk.to_vec())),
            },
            crypto_officer: ex.crypto_officer,
        }),
        generation: 0,
    };
    config::set_override(Some(config));
}

/// Removes the in-process configuration.
pub fn uninstall() {
    config::set_override(None);
}

/// Changes the FIPS setting the way editing the registry does: the process
/// keeps its device connection, and provider handles opened afterwards apply
/// the new setting.
pub fn set_fips(fips: bool) {
    config::edit_override(|config| config.fips = fips);
}

/// The provider's function table, as `GetKeyStorageInterface` returns it.
pub fn function_table() -> &'static KeyStorageFunctionTable {
    &FUNCTION_TABLE
}

/// Live (providers, keys, secrets) handles, for leak checks.
pub fn live_handles() -> (usize, usize, usize) {
    (ops::PROVIDERS.len(), ops::KEYS.len(), ops::SECRETS.len())
}

/// Buffers handed out and not yet freed, for leak checks.
pub fn outstanding_buffers() -> usize {
    alloc::outstanding()
}

/// Drops the cached HSM connection.
pub fn reset_device() {
    crate::device::reset();
}

/// Open-key cache counters (hits, misses, entries held).
pub fn key_cache_stats() -> (u64, u64, usize) {
    crate::keys::cache::stats()
}

/// Times the cached entry for `name` in a scope was reused, or `None` when
/// the key is not cached.
pub fn key_cache_hits(name: &str, machine: bool) -> Option<u64> {
    crate::keys::cache::entry_hits(name, machine)
}

/// ML-DSA `μ` computations on the calling thread, (in the HSM, on the
/// host). NCrypt calls run on the caller's thread, so a test sees only its
/// own.
pub fn mldsa_mu_counts() -> (u64, u64) {
    crate::keys::mldsa::mu_counts()
}
