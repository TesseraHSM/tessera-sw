// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Crypto Officer administration, for `tsra_ksp_admin`.
//!
//! The provider runs as Crypto User and never provisions a partition. A
//! Crypto Officer prepares an EX partition for it, out of band:
//!
//! 1. Pin the device root: [`device_root`] reports the root the device
//!    advertises, to compare with an independently trusted value before
//!    [`pin_root`] records it. Nothing trusts a device on first use.
//! 2. Replace the factory-default Crypto Officer PSK
//!    ([`Officer::rotate_psk`]).
//! 3. Provision the partition: [`Officer::init_partition`] seals a fresh
//!    machine seed into `PartInit` and returns the PTA certificate request
//!    for the partition owner to sign; [`Officer::finalize_partition`]
//!    installs the owner's chain.
//! 4. Replace the factory-default Crypto User PSK the provider presents
//!    ([`Officer::rotate_psk`]) and record its file
//!    ([`set_user_psk_file`]).
//!
//! Secrets come from the CNG DRBG (SP 800-90A), are written only to files
//! protected by the TPM (or DPAPI machine scope), and are never printed. A
//! PSK rotation stages the new PSK in a protected file before the device
//! switches to it and never discards it on failure, so a rotation that is
//! interrupted (or whose response is lost) completes on the next one.
//!
//! This is a Rust API of the `rlib`; the DLL exports none of it.

use std::ffi::OsString;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use tsra_api::*;
use zeroize::Zeroizing;

use crate::cng::PROVIDER_NAME;
use crate::config;
use crate::device::EX_MIN_API_REV;
pub use crate::error::KspError;
pub use crate::error::KspResult;
use crate::win;
pub use crate::win::Protector;

/// Registry value of the pinned device root.
const ROOT_VALUE: &str = "ExRootSpkiSha384";
/// Registry value of the Crypto User PSK file.
const USER_PSK_VALUE: &str = "ExUserPskFile";

/// A partition the host sees.
#[derive(Clone, Debug)]
pub struct Partition {
    pub path: String,
    /// Lowest and highest supported API revisions, if reported.
    pub api_revs: Option<(String, String)>,
    /// Whether it offers EX sessions.
    pub ex: bool,
}

fn rev_name(rev: HsmApiRev) -> String {
    format!("{}.{}", rev.major, rev.minor)
}

/// The partitions the host sees.
pub fn partitions() -> Vec<Partition> {
    HsmPartitionManager::partition_info_list()
        .into_iter()
        .map(|info| {
            let range = info.api_rev_range;
            Partition {
                path: info.path,
                api_revs: range.map(|r| (rev_name(r.min()), rev_name(r.max()))),
                ex: range.is_some_and(|r| r.max() >= EX_MIN_API_REV),
            }
        })
        .collect()
}

/// The EX partition at `path`, or the first one, and its highest revision.
fn ex_partition(path: Option<&str>) -> KspResult<(String, HsmApiRev)> {
    HsmPartitionManager::partition_info_list()
        .into_iter()
        .filter(|info| path.is_none_or(|path| info.path == path))
        .find_map(|info| {
            let max = info.api_rev_range?.max();
            (max >= EX_MIN_API_REV).then_some((info.path, max))
        })
        .ok_or(KspError::DeviceNotFound)
}

fn sha384(data: &[u8]) -> KspResult<[u8; 48]> {
    tsra_crypto::Hasher::hash_vec(&mut tsra_crypto::HashAlgo::sha384(), data)?
        .try_into()
        .map_err(|_| KspError::Internal)
}

fn advertised_root(partition: &HsmPartition) -> KspResult<[u8; 48]> {
    use x509::X509Certificate;
    use x509::X509CertificateOp;
    let pem = partition.cert_chain(0)?;
    let certs = X509Certificate::from_pem_stack(pem.as_bytes()).map_err(|_| KspError::BadData)?;
    let root = certs.last().ok_or(KspError::BadData)?;
    sha384(
        root.subject_public_key_info_der()
            .map_err(|_| KspError::BadData)?,
    )
}

/// The path of the EX partition at `path` (or the first one) and the
/// SHA-384 of the SubjectPublicKeyInfo of the root certificate it
/// advertises. The device is not trusted yet: compare the value with an
/// independently trusted one before pinning it.
pub fn device_root(path: Option<&str>) -> KspResult<(String, [u8; 48])> {
    let (path, rev) = ex_partition(path)?;
    let partition = HsmPartitionManager::open_partition(&path, rev)?;
    let root = advertised_root(&partition)?;
    Ok((path, root))
}

/// A partition role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Officer,
    User,
}

impl Role {
    fn psk_id(self) -> HsmPskId {
        match self {
            Role::Officer => HsmPskId::CO,
            Role::User => HsmPskId::CU,
        }
    }
}

/// Where a rotation stages the new PSK of `out`.
pub fn staged_psk_path(out: &Path) -> PathBuf {
    let mut staged = OsString::from(out.as_os_str());
    staged.push(".new");
    PathBuf::from(staged)
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn write_protected(path: &Path, secret: &[u8], protector: Protector) -> KspResult<()> {
    let unique = (u64::from(std::process::id()) << 32) | NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    win::write_file_atomic(path, &win::protect(protector, secret)?, unique)
}

/// Loads a protected PSK file.
fn load_psk(path: &Path) -> KspResult<Zeroizing<[u8; PSK_LEN]>> {
    let secret = win::unprotect(&win::read_regular_file(path)?)?;
    let psk: [u8; PSK_LEN] = secret
        .as_slice()
        .try_into()
        .map_err(|_| KspError::KeysetEntryBad)?;
    Ok(Zeroizing::new(psk))
}

/// A Crypto Officer's connection to an EX partition. Every session it
/// opens authenticates the device against the pinned root.
pub struct Officer {
    partition: HsmPartition,
    rev: HsmApiRev,
    root: [u8; 48],
}

impl Officer {
    /// Connects to the EX partition at `path` (or the first one). Fails
    /// unless the partition advertises the pinned `root`.
    pub fn connect(path: Option<&str>, root: [u8; 48]) -> KspResult<Self> {
        let (path, rev) = ex_partition(path)?;
        let partition = HsmPartitionManager::open_partition(&path, rev)?;
        if advertised_root(&partition)? != root {
            tracing::error!(path, "the partition does not advertise the pinned root");
            return Err(KspError::Permission);
        }
        Ok(Self {
            partition,
            rev,
            root,
        })
    }

    fn session(&self, role: Role, psk: Option<&[u8; PSK_LEN]>) -> KspResult<HsmSession> {
        let psk = match psk {
            Some(psk) => HsmSessionPsk::with_psk(role.psk_id(), psk),
            None => HsmSessionPsk::new(role.psk_id()),
        };
        Ok(self
            .partition
            .open_session_ex(self.rev, &self.root, psk, HsmSessionSuite::EcdhP384)?)
    }

    /// A session of `role` under its current PSK: the one in `current`, or
    /// the factory default. A staged PSK the device accepts instead is
    /// from a rotation that ended after the device switched; it becomes
    /// `out` first.
    fn current_session(
        &self,
        role: Role,
        current: Option<&Path>,
        out: &Path,
    ) -> KspResult<HsmSession> {
        let psk = current.map(load_psk).transpose()?;
        let err = match self.session(role, psk.as_deref()) {
            Ok(session) => return Ok(session),
            Err(err) => err,
        };
        let staged = staged_psk_path(out);
        if !staged.exists() {
            return Err(err);
        }
        let session = self.session(role, Some(&*load_psk(&staged)?))?;
        std::fs::rename(&staged, out).map_err(|_| KspError::Fail)?;
        tracing::warn!(?role, "completed an interrupted PSK rotation");
        Ok(session)
    }

    /// Replaces `role`'s PSK with a fresh random one, written protected to
    /// `out`. `current` is the protected file of the PSK in use, or `None`
    /// for the factory default of a fresh partition.
    pub fn rotate_psk(
        &self,
        role: Role,
        current: Option<&Path>,
        out: &Path,
        protector: Protector,
    ) -> KspResult<()> {
        let session = self.current_session(role, current, out)?;
        let mut psk = Zeroizing::new([0u8; PSK_LEN]);
        tsra_crypto::Rng::rand_bytes(&mut psk[..])?;
        let staged = staged_psk_path(out);
        write_protected(&staged, &psk[..], protector)?;
        // On failure the staged PSK stays: the device may have switched.
        session.change_psk(&psk)?;
        std::fs::rename(&staged, out).map_err(|_| KspError::Fail)?;
        tracing::info!(?role, "PSK rotated");
        Ok(())
    }

    /// Initializes the partition under the owner's `policy`: seals a fresh
    /// machine seed into `PartInit` and returns the PTA certificate request
    /// for the partition owner to sign. The seed determines the partition's
    /// identity keys, so it is written protected to `seed_out` (which must
    /// not exist) before the device sees it.
    pub fn init_partition(
        &self,
        officer_psk: &Path,
        policy: &[u8],
        seed_out: &Path,
        protector: Protector,
    ) -> KspResult<Vec<u8>> {
        if seed_out.exists() {
            return Err(KspError::Exists);
        }
        let session = self.session(Role::Officer, Some(&*load_psk(officer_psk)?))?;
        let mut seed = Zeroizing::new([0u8; MACH_SEED_LEN]);
        tsra_crypto::Rng::rand_bytes(&mut seed[..])?;
        write_protected(seed_out, &seed[..], protector)?;
        let init = session.part_init_ex(policy, &seed[..])?;
        Ok(init.pta_csr)
    }

    /// Finalizes the partition with the owner's `policy` and the PTA
    /// certificate `chain` (DER, root first).
    pub fn finalize_partition(
        &self,
        officer_psk: &Path,
        policy: &[u8],
        chain: &[Vec<u8>],
    ) -> KspResult<()> {
        let session = self.session(Role::Officer, Some(&*load_psk(officer_psk)?))?;
        let certs: Vec<HsmCert<'_>> = chain.iter().map(|cert| HsmCert { cert }).collect();
        session.part_final_ex(policy, &certs, None)?;
        Ok(())
    }
}

/// The pinned device root, if any.
pub fn pinned_root() -> KspResult<Option<[u8; 48]>> {
    win::reg_binary(win::CONFIG_KEY, ROOT_VALUE)?
        .map(|root| root.try_into().map_err(|_| KspError::BadData))
        .transpose()
}

/// Records `root` as the pinned device root (administrators).
pub fn pin_root(root: &[u8; 48]) -> KspResult<()> {
    win::reg_set_binary(win::CONFIG_KEY, ROOT_VALUE, root)
}

/// The Crypto User PSK file the provider loads: the configured one, or
/// the default in the machine state directory.
pub fn user_psk_file() -> KspResult<PathBuf> {
    match win::reg_string(win::CONFIG_KEY, USER_PSK_VALUE)? {
        Some(path) => Ok(PathBuf::from(path)),
        None => Ok(config::current()?.state_dir.join(config::USER_PSK_FILE)),
    }
}

/// Records `path` (absolute) as the Crypto User PSK file (administrators).
pub fn set_user_psk_file(path: &Path) -> KspResult<()> {
    if !path.is_absolute() {
        return Err(KspError::InvalidParameter);
    }
    win::reg_set_string(win::CONFIG_KEY, USER_PSK_VALUE, &path.to_string_lossy())
}

/// Creates the machine state directory under its protected DACL.
pub fn ensure_state_dir() -> KspResult<PathBuf> {
    let config = config::current()?;
    win::ensure_private_dir(
        &config.state_dir,
        config.machine_state_sddl(),
        config.machine_dir_owner,
    )?;
    Ok(config.state_dir.clone())
}

/// Creates the TPM key that protects stored secrets (administrators).
pub fn create_tpm_key() -> KspResult<()> {
    win::create_tpm_protector_key()
}

/// A protected secret file, as `status` reports it.
#[derive(Clone, Debug)]
pub struct SecretFile {
    pub path: PathBuf,
    /// How it is protected; `None` if it is missing or unreadable.
    pub protector: Option<Protector>,
    /// Whether a rotation left a staged PSK.
    pub staged: bool,
}

impl SecretFile {
    fn inspect(path: PathBuf) -> Self {
        let protector = win::read_regular_file(&path)
            .ok()
            .and_then(|blob| win::protector_of(&blob));
        let staged = staged_psk_path(&path).exists();
        Self {
            path,
            protector,
            staged,
        }
    }
}

/// What `tsra_ksp_admin status` reports. Nothing secret is read.
#[derive(Clone, Debug)]
pub struct Status {
    /// Whether CNG has the provider registered.
    pub registered: bool,
    pub state_dir: PathBuf,
    /// The FIPS policy in effect, and whether Windows enforces it.
    pub fips: bool,
    pub windows_fips: bool,
    pub pinned_root: Option<[u8; 48]>,
    pub user_psk: SecretFile,
    pub tpm_key: bool,
    /// Partitions with the root each EX partition advertises.
    pub partitions: Vec<(Partition, Option<[u8; 48]>)>,
}

/// Reports the provider's configuration, registration and partitions.
pub fn status() -> KspResult<Status> {
    let config = config::current()?;
    let partitions = partitions()
        .into_iter()
        .map(|p| {
            let root = if p.ex {
                device_root(Some(&p.path)).ok().map(|(_, root)| root)
            } else {
                None
            };
            (p, root)
        })
        .collect();
    Ok(Status {
        registered: win::cng_provider_registered(PROVIDER_NAME),
        state_dir: config.state_dir.clone(),
        fips: config.fips,
        windows_fips: win::windows_fips_policy_enabled(),
        pinned_root: pinned_root()?,
        user_psk: SecretFile::inspect(user_psk_file()?),
        tpm_key: win::tpm_protector_key_exists(),
        partitions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotations_stage_next_to_the_target() {
        assert_eq!(
            staged_psk_path(Path::new(r"C:\state\ex-user-psk.bin")),
            PathBuf::from(r"C:\state\ex-user-psk.bin.new")
        );
    }
}
