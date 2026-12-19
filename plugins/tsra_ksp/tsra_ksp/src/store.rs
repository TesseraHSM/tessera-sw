// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Persisted named keys.
//!
//! A named key is one record file in the scope's key directory, named by
//! the SHA-256 of the scope and the case-folded key name (names never become
//! paths). The record holds the key's device-masked blob, which only the
//! HSM can unmask, plus metadata used to rebuild the key object.
//!
//! The masked blob also carries a label bound to the key's name and scope
//! ([`name_label`]). The HSM authenticates the blob and its label, so a
//! record copied over another key's file is detected when it is opened.
//! Restoring an older copy of the same key's record (rollback) is not
//! detected.

use std::path::Path;
use std::path::PathBuf;

use crate::algorithms::SessionMode;
use crate::cng::MAX_KEY_NAME_CHARS;
use crate::config::Config;
use crate::error::KspError;
use crate::error::KspResult;
use crate::win;

const MAGIC: &[u8; 4] = b"TKSP";
const VERSION: u16 = 1;
const EXTENSION: &str = "tksp";
const MAX_RECORD_LEN: usize = 256 * 1024;
const MAX_FIELDS: usize = 64;

const TAG_NAME: u16 = 1;
const TAG_ALGORITHM: u16 = 2;
const TAG_MODE: u16 = 3;
const TAG_EXPORT_POLICY: u16 = 4;
const TAG_KEY_USAGE: u16 = 5;
const TAG_AES_FLAVOR: u16 = 6;
const TAG_CHAINING_MODE: u16 = 7;
const TAG_MESSAGE_BLOCK_LENGTH: u16 = 8;
const TAG_PARAM: u16 = 9;
const TAG_MASKED: u16 = 10;
const TAG_PUBLIC: u16 = 11;
const TAG_CREATED: u16 = 12;

/// A persisted key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub name: String,
    pub algorithm: String,
    pub mode: SessionMode,
    pub export_policy: u32,
    pub key_usage: u32,
    pub aes_flavor: u8,
    pub chaining_mode: String,
    pub message_block_length: u32,
    /// Algorithm-specific parameter (curve bits, PQ parameter set code).
    pub param: u32,
    pub masked: Vec<u8>,
    /// Public key bytes (SPKI DER or raw PQ public key).
    pub public: Vec<u8>,
    /// Creation time, seconds since the Unix epoch.
    pub created: u64,
}

fn mode_code(mode: SessionMode) -> u8 {
    match mode {
        SessionMode::Legacy => 1,
        SessionMode::Ex => 2,
    }
}

fn mode_from_code(code: u8) -> KspResult<SessionMode> {
    match code {
        1 => Ok(SessionMode::Legacy),
        2 => Ok(SessionMode::Ex),
        _ => Err(KspError::KeysetEntryBad),
    }
}

impl KeyRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.masked.len() + self.public.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        let mut field = |tag: u16, data: &[u8]| {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        };
        field(TAG_NAME, self.name.as_bytes());
        field(TAG_ALGORITHM, self.algorithm.as_bytes());
        field(TAG_MODE, &[mode_code(self.mode)]);
        field(TAG_EXPORT_POLICY, &self.export_policy.to_le_bytes());
        field(TAG_KEY_USAGE, &self.key_usage.to_le_bytes());
        field(TAG_AES_FLAVOR, &[self.aes_flavor]);
        field(TAG_CHAINING_MODE, self.chaining_mode.as_bytes());
        field(
            TAG_MESSAGE_BLOCK_LENGTH,
            &self.message_block_length.to_le_bytes(),
        );
        field(TAG_PARAM, &self.param.to_le_bytes());
        field(TAG_MASKED, &self.masked);
        field(TAG_PUBLIC, &self.public);
        field(TAG_CREATED, &self.created.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> KspResult<Self> {
        let bad = KspError::KeysetEntryBad;
        if bytes.len() > MAX_RECORD_LEN || bytes.len() < 6 || &bytes[..4] != MAGIC {
            return Err(bad);
        }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != VERSION {
            return Err(bad);
        }
        let mut fields: std::collections::HashMap<u16, &[u8]> = Default::default();
        let mut rest = &bytes[6..];
        while !rest.is_empty() {
            if rest.len() < 6 || fields.len() >= MAX_FIELDS {
                return Err(bad);
            }
            let tag = u16::from_le_bytes([rest[0], rest[1]]);
            let len = u32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]) as usize;
            let data = rest.get(6..6 + len).ok_or(bad)?;
            // Unknown tags are skipped for forward compatibility; repeats are not.
            if fields.insert(tag, data).is_some() {
                return Err(bad);
            }
            rest = &rest[6 + len..];
        }
        let text = |tag| -> KspResult<String> {
            let data = fields.get(&tag).ok_or(bad)?;
            String::from_utf8(data.to_vec()).map_err(|_| bad)
        };
        let word = |tag| -> KspResult<u32> {
            let data: [u8; 4] = (*fields.get(&tag).ok_or(bad)?)
                .try_into()
                .map_err(|_| bad)?;
            Ok(u32::from_le_bytes(data))
        };
        let byte = |tag| -> KspResult<u8> {
            match fields.get(&tag) {
                Some([b]) => Ok(*b),
                _ => Err(bad),
            }
        };
        let created: [u8; 8] = (*fields.get(&TAG_CREATED).ok_or(bad)?)
            .try_into()
            .map_err(|_| bad)?;
        let record = Self {
            name: text(TAG_NAME)?,
            algorithm: text(TAG_ALGORITHM)?,
            mode: mode_from_code(byte(TAG_MODE)?)?,
            export_policy: word(TAG_EXPORT_POLICY)?,
            key_usage: word(TAG_KEY_USAGE)?,
            aes_flavor: byte(TAG_AES_FLAVOR)?,
            chaining_mode: text(TAG_CHAINING_MODE)?,
            message_block_length: word(TAG_MESSAGE_BLOCK_LENGTH)?,
            param: word(TAG_PARAM)?,
            masked: fields.get(&TAG_MASKED).ok_or(bad)?.to_vec(),
            public: fields.get(&TAG_PUBLIC).ok_or(bad)?.to_vec(),
            created: u64::from_le_bytes(created),
        };
        if record.masked.is_empty() {
            return Err(bad);
        }
        Ok(record)
    }
}

/// Validates a key name and returns its case-folded identity.
pub fn canonical_name(name: &str) -> KspResult<String> {
    let units = name.encode_utf16().count();
    if units == 0 || units > MAX_KEY_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(KspError::InvalidParameter);
    }
    Ok(name.to_lowercase())
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut data = Vec::new();
    for part in parts {
        data.extend_from_slice(&(part.len() as u32).to_le_bytes());
        data.extend_from_slice(part);
    }
    let digest = tsra_crypto::Hasher::hash_vec(&mut tsra_crypto::HashAlgo::sha256(), &data)
        .unwrap_or_default();
    let mut out = [0u8; 32];
    if digest.len() == out.len() {
        out.copy_from_slice(&digest);
    }
    out
}

/// The label bound into a named key's masked blob.
pub fn name_label(name: &str, machine: bool) -> KspResult<Vec<u8>> {
    let canonical = canonical_name(name)?;
    let scope: &[u8] = if machine { b"machine" } else { b"user" };
    Ok(sha256(&[b"tsra-ksp-key-name/v1", scope, canonical.as_bytes()]).to_vec())
}

/// One key directory (machine or the calling user's).
pub struct KeyStore {
    dir: PathBuf,
    machine: bool,
    /// Who may own the directory and its lock.
    owners: win::OwnerPolicy,
}

impl KeyStore {
    /// Opens the store for a scope, creating its directory if needed.
    pub fn open(config: &Config, machine: bool) -> KspResult<Self> {
        let (dir, owners) = if machine {
            win::ensure_private_dir(
                &config.state_dir,
                config.machine_state_sddl(),
                config.machine_dir_owner,
            )?;
            let dir = config.machine_key_dir();
            win::ensure_private_dir(&dir, config.machine_keys_sddl(), config.machine_dir_owner)?;
            (dir, config.machine_dir_owner)
        } else {
            let dir = config.user_key_dir()?;
            let owners = win::OwnerPolicy::SystemAdministratorsOrCurrentUser;
            win::ensure_private_dir(&dir, win::USER_SDDL, owners)?;
            (dir, owners)
        };
        Ok(Self {
            dir,
            machine,
            owners,
        })
    }

    /// The file stem identifying `name` (also its "Unique Name").
    pub fn unique_name(name: &str, machine: bool) -> KspResult<String> {
        let label = name_label(name, machine)?;
        Ok(label.iter().map(|b| format!("{b:02x}")).collect())
    }

    fn path(&self, name: &str) -> KspResult<PathBuf> {
        Ok(self
            .dir
            .join(Self::unique_name(name, self.machine)?)
            .with_extension(EXTENSION))
    }

    fn lock(&self) -> KspResult<win::NamedMutex> {
        let digest = sha256(&[self.dir.to_string_lossy().to_lowercase().as_bytes()]);
        let tag: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
        win::NamedMutex::new(&format!("Global\\TsraKspStore-{tag}"), self.owners)
    }

    /// Loads the record for `name`.
    pub fn load(&self, name: &str) -> KspResult<KeyRecord> {
        let bytes = win::read_regular_file(&self.path(name)?)?;
        let record = KeyRecord::decode(&bytes)?;
        if canonical_name(&record.name)? != canonical_name(name)? {
            return Err(KspError::KeysetEntryBad);
        }
        Ok(record)
    }

    pub fn exists(&self, name: &str) -> KspResult<bool> {
        Ok(self.path(name)?.exists())
    }

    /// Saves `record`; without `overwrite`, an existing key is an error.
    pub fn save(&self, record: &KeyRecord, overwrite: bool) -> KspResult<()> {
        let path = self.path(&record.name)?;
        let lock = self.lock()?;
        lock.lock()?;
        let result = if !overwrite && path.exists() {
            Err(KspError::Exists)
        } else {
            let mut unique = [0u8; 8];
            tsra_crypto::Rng::rand_bytes(&mut unique).map_err(|_| KspError::Internal)?;
            win::write_file_atomic(&path, &record.encode(), u64::from_le_bytes(unique))
        };
        lock.unlock()?;
        result
    }

    /// Deletes `name`'s record.
    pub fn delete(&self, name: &str) -> KspResult<()> {
        match std::fs::remove_file(self.path(name)?) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(KspError::KeyNotFound),
            Err(_) => Err(KspError::Permission),
        }
    }

    /// Every readable record in the store, sorted by name.
    pub fn list(&self) -> KspResult<Vec<KeyRecord>> {
        let mut records = Vec::new();
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(records),
            Err(_) => return Err(KspError::Permission),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some(EXTENSION) {
                continue;
            }
            match Self::read_record(&path) {
                Ok(record) => records.push(record),
                Err(err) => {
                    tracing::warn!(path = %path.display(), ?err, "skipping unreadable key record")
                }
            }
        }
        records.sort_by_key(|r| r.name.to_lowercase());
        Ok(records)
    }

    fn read_record(path: &Path) -> KspResult<KeyRecord> {
        KeyRecord::decode(&win::read_regular_file(path)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> KeyRecord {
        KeyRecord {
            name: "Web Server Key".into(),
            algorithm: "ECDSA_P384".into(),
            mode: SessionMode::Legacy,
            export_policy: 0,
            key_usage: 2,
            aes_flavor: 0,
            chaining_mode: String::new(),
            message_block_length: 0,
            param: 384,
            masked: vec![1, 2, 3, 4],
            public: vec![5, 6],
            created: 1_700_000_000,
        }
    }

    #[test]
    fn records_round_trip() {
        let record = sample();
        assert_eq!(KeyRecord::decode(&record.encode()), Ok(record));
    }

    #[test]
    fn malformed_records_are_rejected() {
        let good = sample().encode();
        assert!(
            KeyRecord::decode(&good[..good.len() - 1]).is_err(),
            "truncated"
        );
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(KeyRecord::decode(&bad_magic).is_err());
        let mut bad_version = good.clone();
        bad_version[4] = 9;
        assert!(KeyRecord::decode(&bad_version).is_err());
        let mut duplicate = good.clone();
        duplicate.extend_from_slice(&TAG_NAME.to_le_bytes());
        duplicate.extend_from_slice(&1u32.to_le_bytes());
        duplicate.push(b'x');
        assert!(KeyRecord::decode(&duplicate).is_err(), "repeated field");
        let mut huge_len = good[..6].to_vec();
        huge_len.extend_from_slice(&TAG_NAME.to_le_bytes());
        huge_len.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(KeyRecord::decode(&huge_len).is_err());
        let mut unknown = good.clone();
        unknown.extend_from_slice(&999u16.to_le_bytes());
        unknown.extend_from_slice(&0u32.to_le_bytes());
        assert!(
            KeyRecord::decode(&unknown).is_ok(),
            "unknown fields are skipped"
        );
    }

    #[test]
    fn names_are_validated_and_case_folded() {
        assert_eq!(canonical_name("MyKey").expect("name"), "mykey");
        assert!(canonical_name("").is_err());
        assert!(canonical_name(&"k".repeat(MAX_KEY_NAME_CHARS + 1)).is_err());
        assert!(canonical_name("bad\nname").is_err());
        assert_eq!(
            name_label("MyKey", true).expect("label"),
            name_label("mykey", true).expect("label")
        );
        assert_ne!(
            name_label("MyKey", true).expect("label"),
            name_label("MyKey", false).expect("label"),
            "scope is part of the binding"
        );
        let unique = KeyStore::unique_name("../../etc", false).expect("unique");
        assert!(unique.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
