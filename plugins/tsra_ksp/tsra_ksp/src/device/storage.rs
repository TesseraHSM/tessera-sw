// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows implementations of the SDK resiliency traits.
//!
//! The SDK keeps partition recovery state (backup masking key, masked
//! unwrapping key, restore epoch) through [`ResiliencyStorage`] and
//! serializes recovery across processes with [`ResiliencyLock`]. Here the
//! storage is one file per entry in the provider's private state directory
//! and the lock is a named kernel mutex shared by every process that may use
//! that directory.

use std::path::PathBuf;
use std::sync::Arc;

use tsra_api::HsmError;
use tsra_api::HsmResult;
use tsra_api::ResiliencyLock;
use tsra_api::ResiliencyStorage;

use crate::error::KspError;
use crate::win;

/// Resiliency entries stored as files named by the hex of their key.
///
/// Entries are never deleted. When the device can't unmask a key passed to
/// `EstablishCredential`, the SDK takes the stored backup masking and
/// unwrapping keys to be stale, deletes them and provisions a new masking
/// key, which orphans every key masked under the old one. But the device
/// fails the same way for a masked owner backup key from an earlier
/// partition incarnation, or after the owner backup key or POTA key changed.
/// Keeping the entries leaves those keys recoverable.
#[derive(Clone)]
pub struct FileStorage {
    dir: Arc<PathBuf>,
}

/// Longest storage key accepted (the SDK uses labels under 128 bytes).
const MAX_STORAGE_KEY_LEN: usize = 255;

impl FileStorage {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir: Arc::new(dir) }
    }

    fn path(&self, key: &str) -> HsmResult<PathBuf> {
        if key.is_empty() || key.len() > MAX_STORAGE_KEY_LEN {
            return Err(HsmError::InvalidArgument);
        }
        let mut name = String::with_capacity(key.len() * 2 + 4);
        for b in key.bytes() {
            name.push_str(&format!("{b:02x}"));
        }
        name.push_str(".bin");
        Ok(self.dir.join(name))
    }
}

impl ResiliencyStorage for FileStorage {
    fn read(&self, key: &str) -> HsmResult<Vec<u8>> {
        match win::read_regular_file(&self.path(key)?) {
            Ok(data) => Ok(data),
            Err(KspError::KeyNotFound) => Err(HsmError::NotFound),
            Err(_) => Err(HsmError::InternalError),
        }
    }

    fn write(&self, key: &str, data: &[u8]) -> HsmResult<()> {
        let mut unique = [0u8; 8];
        tsra_crypto::Rng::rand_bytes(&mut unique).map_err(|_| HsmError::RngError)?;
        win::write_file_atomic(&self.path(key)?, data, u64::from_le_bytes(unique))
            .map_err(|_| HsmError::InternalError)
    }

    /// Keeps the entry and fails (see [`FileStorage`]).
    fn clear(&self, key: &str) -> HsmResult<()> {
        tracing::warn!(key, "kept a resiliency entry the SDK asked to delete");
        // The SDK clears entries only after this error. Initialization
        // doesn't retry it, and each recovery retry fails the same way.
        Err(HsmError::MaskedKeyDecodeFailed)
    }
}

/// Cross-process resiliency lock backed by a named mutex.
pub struct MutexLock(win::NamedMutex);

impl MutexLock {
    pub fn new(name: &str, owners: win::OwnerPolicy) -> Result<Self, KspError> {
        win::NamedMutex::new(name, owners).map(Self)
    }

    /// Runs `f` while holding the lock. The lock is released even if `f`
    /// panics: the FFI boundary catches panics, so the calling thread lives
    /// on and would otherwise keep the host-wide mutex.
    pub fn with<R>(&self, f: impl FnOnce() -> R) -> Result<R, KspError> {
        self.0.lock()?;
        let _held = Held(&self.0);
        Ok(f())
    }
}

/// Releases an acquired mutex when dropped, including during unwinding.
struct Held<'a>(&'a win::NamedMutex);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if self.0.unlock().is_err() {
            tracing::warn!("failed to release the resiliency lock");
        }
    }
}

impl ResiliencyLock for MutexLock {
    fn lock(&self) -> HsmResult<()> {
        self.0.lock().map_err(|_| HsmError::InternalError)
    }

    fn unlock(&self) -> HsmResult<()> {
        self.0.unlock().map_err(|_| HsmError::InternalError)
    }
}

/// Name of the host-wide lock guarding one state directory.
pub fn lock_name(state_dir: &std::path::Path) -> String {
    let normalized = state_dir.to_string_lossy().to_lowercase();
    let digest =
        tsra_crypto::Hasher::hash_vec(&mut tsra_crypto::HashAlgo::sha256(), normalized.as_bytes())
            .unwrap_or_default();
    let tag: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("Global\\TsraKspResiliency-{tag}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_storage_round_trip() {
        let dir = std::env::temp_dir().join(format!("tsra_ksp_res_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let storage = FileStorage::new(dir.clone());
        assert_eq!(storage.read("bmk"), Err(HsmError::NotFound));
        storage.write("bmk", b"masked").expect("write");
        assert_eq!(storage.read("bmk").expect("read"), b"masked");
        storage.write("bmk", b"masked2").expect("overwrite");
        assert_eq!(storage.read("bmk").expect("read"), b"masked2");
        assert_eq!(storage.clear("bmk"), Err(HsmError::MaskedKeyDecodeFailed));
        assert_eq!(storage.read("bmk").expect("kept"), b"masked2");
        assert!(storage.write("", b"x").is_err());
        assert!(
            storage.write("../../x", b"x").is_ok(),
            "keys are hex-encoded, never paths"
        );
        assert!(!dir.parent().expect("parent").join("x").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_names_are_stable_and_distinct() {
        let a = lock_name(std::path::Path::new(r"C:\ProgramData\A"));
        assert_eq!(a, lock_name(std::path::Path::new(r"c:\programdata\a")));
        assert_ne!(a, lock_name(std::path::Path::new(r"C:\ProgramData\B")));
        assert!(a.starts_with("Global\\"));
    }

    #[test]
    fn lock_is_released_when_the_closure_panics() {
        let name = format!(
            "Local\\TsraKspLockTest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        );
        let lock = Arc::new(
            MutexLock::new(&name, win::OwnerPolicy::SystemAdministratorsOrCurrentUser)
                .expect("mutex"),
        );
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lock.with(|| -> u8 { panic!("the closure panics while holding the lock") })
        }));
        assert!(panicked.is_err());
        // The mutex is reentrant for its owner, so acquire it from another thread.
        let (sent, received) = std::sync::mpsc::channel();
        let other = Arc::clone(&lock);
        std::thread::spawn(move || {
            let _ = sent.send(other.with(|| ()).is_ok());
        });
        assert_eq!(
            received.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(true),
            "another thread acquires the lock"
        );
    }
}
