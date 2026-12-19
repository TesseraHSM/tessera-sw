// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A bounded, per-process cache of opened key material.
//!
//! Opening a persisted key unmasks it on the device, one round trip per open.
//! The cache keeps the material of recently opened keys, so opening the same,
//! unchanged record again skips that round trip. Every open still reads and
//! decodes the record, and an entry is used only when the record's digest is
//! unchanged: a record that another process overwrote, deleted or tampered
//! with is validated again (or refused) exactly as without the cache. Only
//! material that passed the label and public-key checks is cached. Entries
//! belong to one device connection and go away with it.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use std::sync::LazyLock;

use parking_lot::Mutex;
use tsra_crypto::HashAlgo;
use tsra_crypto::Hasher;

use super::Material;
use crate::device::Device;
use crate::error::KspError;
use crate::error::KspResult;
use crate::store::KeyRecord;
use crate::store::canonical_name;

/// Most entries kept. On legacy partitions each entry keeps an unmasked key
/// alive on the device, so the bound also caps the vault slots it holds.
pub const CAPACITY: usize = 32;

/// SHA-256 of a record's encoding.
pub type Digest = [u8; 32];

/// Identifies a persisted key on one device connection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    device: u64,
    machine: bool,
    name: String,
}

impl CacheKey {
    pub fn new(device: &Device, machine: bool, name: &str) -> KspResult<Self> {
        Ok(Self {
            device: device.id,
            machine,
            name: canonical_name(name)?,
        })
    }
}

/// The digest an entry must match: SHA-256 of the record's encoding.
pub fn digest(record: &KeyRecord) -> KspResult<Digest> {
    let hash = Hasher::hash_vec(&mut HashAlgo::sha256(), &record.encode())
        .map_err(|_| KspError::Internal)?;
    hash.try_into().map_err(|_| KspError::Internal)
}

struct Entry<V> {
    digest: Digest,
    value: V,
    used: u64,
    hits: u64,
}

/// Least-recently-used map from a key to a value and the digest it was
/// validated for.
pub struct BoundedCache<K, V> {
    entries: HashMap<K, Entry<V>>,
    capacity: usize,
    clock: u64,
    hits: u64,
    misses: u64,
}

impl<K: Clone + Eq + Hash, V: Clone> BoundedCache<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            clock: 0,
            hits: 0,
            misses: 0,
        }
    }

    /// The value cached for `key`, if it was validated for `digest`. A stale
    /// entry is removed and returned in `stale`, for the caller to drop
    /// outside any lock.
    pub fn get(&mut self, key: &K, digest: &Digest, stale: &mut Option<V>) -> Option<V> {
        self.clock += 1;
        match self.entries.get_mut(key) {
            Some(entry) if entry.digest == *digest => {
                entry.used = self.clock;
                entry.hits += 1;
                self.hits += 1;
                Some(entry.value.clone())
            }
            Some(_) => {
                *stale = self.entries.remove(key).map(|entry| entry.value);
                self.misses += 1;
                None
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    /// Caches `value`, validated for `digest`, evicting the least recently
    /// used entry when full. Returns the values it displaced, for the caller
    /// to drop outside any lock.
    pub fn insert(&mut self, key: K, digest: Digest, value: V) -> Vec<V> {
        let mut displaced = Vec::new();
        if self.capacity == 0 {
            displaced.push(value);
            return displaced;
        }
        self.clock += 1;
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(key, _)| key.clone());
            if let Some(entry) = oldest.and_then(|oldest| self.entries.remove(&oldest)) {
                displaced.push(entry.value);
            }
        }
        let entry = Entry {
            digest,
            value,
            used: self.clock,
            hits: 0,
        };
        if let Some(old) = self.entries.insert(key, entry) {
            displaced.push(old.value);
        }
        displaced
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.entries.remove(key).map(|entry| entry.value)
    }

    /// Removes every entry whose key matches, returning their values.
    pub fn take_where(&mut self, mut matches: impl FnMut(&K) -> bool) -> Vec<V> {
        let keys: Vec<K> = self
            .entries
            .keys()
            .filter(|key| matches(key))
            .cloned()
            .collect();
        keys.iter()
            .filter_map(|key| self.entries.remove(key))
            .map(|entry| entry.value)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Hits and misses so far.
    pub fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }

    /// Hits of the entries whose key matches, summed; `None` when no entry
    /// matches.
    pub fn entry_hits(&self, mut matches: impl FnMut(&K) -> bool) -> Option<u64> {
        self.entries
            .iter()
            .filter(|(key, _)| matches(key))
            .map(|(_, entry)| entry.hits)
            .reduce(|a, b| a + b)
    }
}

static CACHE: LazyLock<Mutex<BoundedCache<CacheKey, Arc<Material>>>> =
    LazyLock::new(|| Mutex::new(BoundedCache::new(CAPACITY)));

// Every wrapper drops displaced material after releasing the lock: dropping
// the last reference to an unmasked key deletes it on the device.

pub fn get(key: &CacheKey, digest: &Digest) -> Option<Arc<Material>> {
    let mut stale = None;
    let found = CACHE.lock().get(key, digest, &mut stale);
    drop(stale);
    found
}

pub fn insert(key: CacheKey, digest: Digest, material: Arc<Material>) {
    let displaced = CACHE.lock().insert(key, digest, material);
    drop(displaced);
}

/// Forgets a key that was deleted or overwritten.
pub fn forget(key: &CacheKey) {
    let removed = CACHE.lock().remove(key);
    drop(removed);
}

/// Forgets every key of the device connection `device`.
pub fn forget_device(device: u64) {
    let removed = CACHE.lock().take_where(|key| key.device == device);
    drop(removed);
}

/// Hits, misses and current entries, for tests.
pub fn stats() -> (u64, u64, usize) {
    let cache = CACHE.lock();
    let (hits, misses) = cache.stats();
    (hits, misses, cache.len())
}

/// Hits of the entry cached for `name` in a scope (on any connection), or
/// `None` when it is not cached; for tests.
pub fn entry_hits(name: &str, machine: bool) -> Option<u64> {
    let name = canonical_name(name).ok()?;
    CACHE
        .lock()
        .entry_hits(|key| key.machine == machine && key.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> String {
        name.to_owned()
    }

    fn get<K: Clone + Eq + Hash, V: Clone>(
        cache: &mut BoundedCache<K, V>,
        key: &K,
        digest: &Digest,
    ) -> Option<V> {
        let mut stale = None;
        cache.get(key, digest, &mut stale)
    }

    #[test]
    fn hit_needs_the_validated_digest() {
        let mut cache = BoundedCache::new(4);
        assert!(cache.insert(key("a"), [1; 32], 10).is_empty());
        assert_eq!(get(&mut cache, &key("a"), &[1; 32]), Some(10));
        let mut stale = None;
        assert_eq!(
            cache.get(&key("a"), &[2; 32], &mut stale),
            None,
            "changed record"
        );
        assert_eq!(stale, Some(10), "the stale value is handed back");
        assert_eq!(
            get(&mut cache, &key("a"), &[1; 32]),
            None,
            "stale entry dropped"
        );
        assert_eq!(get(&mut cache, &key("b"), &[1; 32]), None);
        assert_eq!(cache.stats(), (1, 3));
    }

    #[test]
    fn evicts_the_least_recently_used() {
        let mut cache = BoundedCache::new(2);
        cache.insert(key("a"), [0; 32], 1);
        cache.insert(key("b"), [0; 32], 2);
        assert_eq!(get(&mut cache, &key("a"), &[0; 32]), Some(1));
        assert_eq!(cache.insert(key("c"), [0; 32], 3), vec![2], "b evicted");
        assert_eq!(cache.len(), 2);
        assert_eq!(get(&mut cache, &key("b"), &[0; 32]), None);
        assert_eq!(get(&mut cache, &key("a"), &[0; 32]), Some(1));
        assert_eq!(get(&mut cache, &key("c"), &[0; 32]), Some(3));
    }

    #[test]
    fn replacing_an_entry_does_not_evict_another() {
        let mut cache = BoundedCache::new(2);
        cache.insert(key("a"), [0; 32], 1);
        cache.insert(key("b"), [0; 32], 2);
        assert_eq!(
            cache.insert(key("a"), [9; 32], 3),
            vec![1],
            "old a handed back"
        );
        assert_eq!(cache.len(), 2);
        assert_eq!(get(&mut cache, &key("a"), &[9; 32]), Some(3));
        assert_eq!(get(&mut cache, &key("b"), &[0; 32]), Some(2));
    }

    #[test]
    fn remove_take_where_and_zero_capacity() {
        let mut cache = BoundedCache::new(4);
        cache.insert((1u64, key("a")), [0; 32], 1);
        cache.insert((2u64, key("a")), [0; 32], 2);
        cache.insert((2u64, key("b")), [0; 32], 3);
        assert_eq!(cache.remove(&(1, key("a"))), Some(1));
        assert_eq!(get(&mut cache, &(1, key("a")), &[0; 32]), None);
        let mut taken = cache.take_where(|(device, _)| *device == 2);
        taken.sort_unstable();
        assert_eq!(taken, vec![2, 3]);
        assert_eq!(cache.len(), 0);
        let mut none = BoundedCache::new(0);
        assert_eq!(none.insert(key("a"), [0; 32], 1), vec![1]);
        assert_eq!(none.len(), 0);
    }
}
