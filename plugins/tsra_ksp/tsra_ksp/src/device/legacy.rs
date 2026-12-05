// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Legacy (API revision 1.0) partitions: ID+PIN credentials and MBOR.
//!
//! Every process that opens the provider calls `HsmPartition::init` with the
//! same machine credential and SDK resiliency enabled. The first call after
//! a power cycle provisions the partition; later calls find the credential
//! established and adopt the stored backup masking key, so keys masked
//! before a device reset keep working.

use std::sync::Arc;

use tsra_api::*;
use tsra_crypto::DerEccPublicKey;
use tsra_crypto::EccPrivateKey;
use tsra_crypto::EcdsaAlgo;
use tsra_crypto::ExportableKey;
use tsra_crypto::HashAlgo;
use tsra_crypto::ImportableKey;
use tsra_crypto::PrivateKey;
use tsra_crypto::Signer;
use zeroize::Zeroizing;

use super::storage::FileStorage;
use super::storage::MutexLock;
use crate::config::Config;
use crate::config::LegacyProvisioning;
use crate::error::KspError;
use crate::error::KspResult;
use crate::win;

/// The legacy API revision.
pub const LEGACY_API_REV: HsmApiRev = HsmApiRev { major: 1, minor: 0 };

/// Length of the stored `id || pin` credential.
const CREDENTIAL_LEN: usize = 32;
const CREDENTIAL_FILE: &str = "legacy-credentials.bin";
/// Resiliency-storage entry holding the masked owner backup key.
const MOBK_STORAGE_KEY: &str = "tsra_ksp.mobk";

/// Signs the device PID key with the partition owner trust anchor (POTA).
#[derive(Clone)]
struct PotaEndorser {
    private_key: Zeroizing<Vec<u8>>,
    public_key_der: Vec<u8>,
}

impl PotaEndorser {
    fn new(private_key: Zeroizing<Vec<u8>>) -> KspResult<Self> {
        let key = EccPrivateKey::from_bytes(&private_key).map_err(|_| KspError::DeviceNotReady)?;
        let public = key.public_key().map_err(|_| KspError::DeviceNotReady)?;
        let len = public
            .to_bytes(None)
            .map_err(|_| KspError::DeviceNotReady)?;
        let mut public_key_der = vec![0u8; len];
        public
            .to_bytes(Some(&mut public_key_der))
            .map_err(|_| KspError::DeviceNotReady)?;
        Ok(Self {
            private_key,
            public_key_der,
        })
    }

    /// ECDSA-SHA384 over the uncompressed PID point `04 || x || y`.
    fn endorse_pid(&self, pid_pub_key_der: &[u8]) -> HsmResult<HsmPotaEndorsementData> {
        let pid =
            DerEccPublicKey::from_der(pid_pub_key_der).map_err(|_| HsmError::InternalError)?;
        let mut point = Vec::with_capacity(1 + pid.x().len() + pid.y().len());
        point.push(0x04);
        point.extend_from_slice(pid.x());
        point.extend_from_slice(pid.y());
        let key =
            EccPrivateKey::from_bytes(&self.private_key).map_err(|_| HsmError::InternalError)?;
        let mut algo = EcdsaAlgo::new(HashAlgo::sha384());
        let signature =
            Signer::sign_vec(&mut algo, &key, &point).map_err(|_| HsmError::InternalError)?;
        Ok(HsmPotaEndorsementData::new(
            &signature,
            &self.public_key_der,
        ))
    }
}

impl PotaEndorsementCallback for PotaEndorser {
    fn endorse(
        &self,
        _pota_pub_key_der: &[u8],
        pid_pub_key_der: &[u8],
        _pid_cert_chain_pem: &[u8],
    ) -> HsmResult<HsmPotaEndorsementData> {
        self.endorse_pid(pid_pub_key_der)
    }
}

/// Supplies the stored masked owner backup key during recovery.
struct StoredMobk(FileStorage);

impl MobkProviderCallback for StoredMobk {
    fn get_mobk(&self) -> HsmResult<Vec<u8>> {
        self.0.read(MOBK_STORAGE_KEY)
    }
}

/// Loads the machine credential, creating it on first use.
fn credentials(config: &Config, lock: &MutexLock) -> KspResult<HsmCredentials> {
    let raw = match &config.legacy.credentials {
        Some(source) => source.load()?,
        None => {
            let path = config.state_dir.join(CREDENTIAL_FILE);
            lock.with(|| -> KspResult<Zeroizing<Vec<u8>>> {
                match win::read_regular_file(&path) {
                    Ok(blob) => win::unprotect(&blob),
                    Err(KspError::KeyNotFound) => {
                        let mut fresh = Zeroizing::new(vec![0u8; CREDENTIAL_LEN]);
                        tsra_crypto::Rng::rand_bytes(&mut fresh).map_err(|_| KspError::Internal)?;
                        let protector = if win::create_tpm_protector_key().is_ok() {
                            win::Protector::Tpm
                        } else {
                            win::Protector::Dpapi
                        };
                        let blob = win::protect(protector, &fresh)?;
                        win::write_file_atomic(&path, &blob, u64::from(std::process::id()))?;
                        Ok(fresh)
                    }
                    Err(err) => Err(err),
                }
            })??
        }
    };
    if raw.len() != CREDENTIAL_LEN {
        return Err(KspError::KeysetEntryBad);
    }
    Ok(HsmCredentials::new(&raw[..16], &raw[16..]))
}

/// Opens a legacy partition, provisioning or re-joining it, and a session.
pub fn open(config: &Config, path: &str) -> KspResult<(HsmPartition, HsmSession)> {
    win::ensure_private_dir(
        &config.state_dir,
        config.machine_state_sddl(),
        config.machine_dir_owner,
    )?;
    let resiliency_dir = config.resiliency_dir();
    win::ensure_private_dir(
        &resiliency_dir,
        config.machine_state_sddl(),
        config.machine_dir_owner,
    )?;
    let storage = FileStorage::new(resiliency_dir);
    let lock = Arc::new(MutexLock::new(
        &super::storage::lock_name(&config.state_dir),
        config.machine_dir_owner,
    )?);
    let creds = credentials(config, &lock)?;

    let partition = HsmPartitionManager::open_partition(path, LEGACY_API_REV)?;
    // Hold the host-wide lock from choosing the owner backup key through
    // storing the masked key, so concurrent first opens see each other's
    // result. The SDK takes the same lock, which is reentrant, inside `init`.
    lock.with(|| init(config, &partition, creds, &storage, &lock))??;

    let session = partition.open_session(LEGACY_API_REV, &creds, None)?;
    Ok((partition, session))
}

fn resiliency_config(
    storage: &FileStorage,
    lock: &Arc<MutexLock>,
    pota_callback: Option<Box<dyn PotaEndorsementCallback>>,
    mobk_callback: Option<Box<dyn MobkProviderCallback>>,
) -> HsmResiliencyConfig {
    HsmResiliencyConfig {
        storage: Box::new(storage.clone()),
        lock: lock.clone(),
        pota_callback,
        mobk_callback,
    }
}

/// Initializes the partition, or joins it when an earlier open initialized
/// it since the device last reset.
fn init(
    config: &Config,
    partition: &HsmPartition,
    creds: HsmCredentials,
    storage: &FileStorage,
    lock: &Arc<MutexLock>,
) -> KspResult<()> {
    let (obk, pota_private_key) = match &config.legacy.provisioning {
        LegacyProvisioning::Tpm => {
            return partition
                .init(
                    creds,
                    None,
                    None,
                    HsmOwnerBackupKeyConfig::new(
                        HsmOwnerBackupKeySource::Tpm,
                        HsmOwnerBackupKey::default(),
                    ),
                    HsmPotaEndorsement::new(HsmPotaEndorsementSource::Tpm, None),
                    Some(resiliency_config(storage, lock, None, None)),
                )
                .map_err(|err| backups_kept(config, err));
        }
        LegacyProvisioning::Caller {
            obk,
            pota_private_key,
        } => (obk, pota_private_key),
    };
    let endorser = PotaEndorser::new(pota_private_key.load()?)?;
    let endorsement = endorser.endorse_pid(&partition.pub_key()?)?;
    let init_with = |backup_key: HsmOwnerBackupKey| {
        partition.init(
            creds,
            None,
            None,
            HsmOwnerBackupKeyConfig::new(HsmOwnerBackupKeySource::Caller, backup_key),
            HsmPotaEndorsement::new(HsmPotaEndorsementSource::Caller, Some(endorsement.clone())),
            Some(resiliency_config(
                storage,
                lock,
                Some(Box::new(endorser.clone())),
                Some(Box::new(StoredMobk(storage.clone()))),
            )),
        )
    };

    // `init_bk3` runs once per partition incarnation, and only that
    // incarnation can unmask the masked key it returns. So offer the owner
    // backup key first: after a cold reset or reallocation the stored masked
    // key is stale.
    match init_with(HsmOwnerBackupKey::from_obk(&obk.load()?)) {
        Ok(()) => {
            let mobk = partition.mobk_vec();
            if !mobk.is_empty() {
                storage.write(MOBK_STORAGE_KEY, &mobk)?;
            }
            Ok(())
        }
        Err(HsmError::Bk3AlreadyInitialized) => {
            // An earlier open initialized this incarnation and, under the
            // lock held here, stored its masked key, unless it stopped in
            // between and left none or one from an earlier incarnation.
            let Ok(mobk) = storage.read(MOBK_STORAGE_KEY) else {
                tracing::warn!(
                    "the partition's backup key was initialized without storing its masked \
                     key; power-cycle the device"
                );
                return Err(KspError::DeviceNotReady);
            };
            match init_with(HsmOwnerBackupKey::from_masked_key(&mobk)) {
                Err(HsmError::MaskedKeyDecodeFailed) => {
                    tracing::warn!(
                        "the partition can't unmask the stored masked owner backup key or \
                         backup keys, most likely because an earlier open stopped before \
                         storing its masked key; kept them; power-cycle the device"
                    );
                    Err(KspError::DeviceNotReady)
                }
                result => Ok(result?),
            }
        }
        Err(err) => Err(backups_kept(config, err)),
    }
}

/// Maps the error the SDK returns after [`FileStorage`] refused to delete
/// backup keys that the partition can't unmask under the current owner
/// backup key.
fn backups_kept(config: &Config, err: HsmError) -> KspError {
    if !matches!(err, HsmError::MaskedKeyDecodeFailed) {
        return err.into();
    }
    tracing::warn!(
        dir = %config.resiliency_dir().display(),
        "the partition can't unmask the stored backup keys, so they were kept: restore the \
         owner backup key, POTA key and firmware they were stored under, or, to start over \
         without the keys they protect, delete them and power-cycle the device"
    );
    KspError::DeviceNotReady
}
