// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Opaque handle tables for provider, key and secret objects.
//!
//! A CNG handle is a caller-held integer; the provider must never trust it.
//! Handles here encode a slot index and a per-slot generation, XORed with a
//! random per-table salt. Lookups validate the index, the generation and the
//! slot occupancy, so stale handles (freed objects), forged values and handles
//! of another object type are rejected instead of being dereferenced.
//!
//! Objects are stored as `Arc<T>`: a lookup clones the `Arc` under a short
//! read lock and returns, so no table lock is ever held across device I/O,
//! and freeing a handle while another thread uses the object is safe.

use std::sync::Arc;

use parking_lot::RwLock;

use crate::error::KspError;
use crate::error::KspResult;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("tsra_ksp supports 64-bit Windows targets only");

/// Upper bound on live objects per table, bounding memory use.
const MAX_LIVE_HANDLES: usize = 1 << 20;

/// Width of the slot-index field in the handle's low half.
const INDEX_BITS: u32 = 32;
const INDEX_MASK: u64 = (1 << INDEX_BITS) - 1;

struct Slot<T> {
    generation: u32,
    value: Option<Arc<T>>,
}

struct Slots<T> {
    entries: Vec<Slot<T>>,
    free: Vec<u32>,
    live: usize,
}

/// A table of live objects addressed by opaque, validated handles.
pub struct HandleTable<T> {
    salt: u64,
    slots: RwLock<Slots<T>>,
}

/// Slot-index bits that set each table's namespace apart. Every table's salt
/// carries its own `domain` in these bits, which the random part never
/// touches, so a handle from another table decodes to a slot index of at
/// least `1 << 30`, which no table ever holds (`MAX_LIVE_HANDLES`), whatever
/// the system RNG returns.
const DOMAIN_SHIFT: u32 = 30;
const DOMAIN_MASK: u64 = 0b11 << DOMAIN_SHIFT;

impl<T> HandleTable<T> {
    /// Creates an empty table with a fresh random salt in namespace `domain`
    /// (1, 2 or 3; each table of the provider uses its own).
    pub fn new(domain: u8) -> Self {
        Self::with_salt(random_salt(), domain)
    }

    fn with_salt(random: u64, domain: u8) -> Self {
        Self {
            salt: (random & !DOMAIN_MASK) | (u64::from(domain) << DOMAIN_SHIFT & DOMAIN_MASK),
            slots: RwLock::new(Slots {
                entries: Vec::new(),
                free: Vec::new(),
                live: 0,
            }),
        }
    }

    fn encode(&self, index: u32, generation: u32) -> usize {
        // `index + 1` keeps the raw value nonzero for generation 0.
        let raw = (u64::from(generation) << INDEX_BITS) | (u64::from(index) + 1);
        (raw ^ self.salt) as usize
    }

    fn decode(&self, handle: usize) -> KspResult<(usize, u32)> {
        let raw = (handle as u64) ^ self.salt;
        let low = raw & INDEX_MASK;
        if low == 0 {
            return Err(KspError::InvalidHandle);
        }
        Ok(((low - 1) as usize, (raw >> INDEX_BITS) as u32))
    }

    /// Stores `value` and returns its new handle (never zero).
    pub fn insert(&self, value: Arc<T>) -> KspResult<usize> {
        let mut slots = self.slots.write();
        if slots.live >= MAX_LIVE_HANDLES {
            return Err(KspError::NoMemory);
        }
        let index = match slots.free.pop() {
            Some(index) => index,
            None => {
                let index = u32::try_from(slots.entries.len()).map_err(|_| KspError::NoMemory)?;
                slots.entries.push(Slot {
                    generation: 0,
                    value: None,
                });
                index
            }
        };
        let slot = slots
            .entries
            .get_mut(index as usize)
            .ok_or(KspError::Internal)?;
        let mut handle = self.encode(index, slot.generation);
        if handle == 0 {
            // A salt collision: skip this generation so the handle is nonzero.
            slot.generation = slot.generation.wrapping_add(1);
            handle = self.encode(index, slot.generation);
        }
        slot.value = Some(value);
        slots.live += 1;
        Ok(handle)
    }

    /// Returns the object behind `handle`.
    pub fn get(&self, handle: usize) -> KspResult<Arc<T>> {
        let (index, generation) = self.decode(handle)?;
        let slots = self.slots.read();
        match slots.entries.get(index) {
            Some(slot) if slot.generation == generation => {
                slot.value.clone().ok_or(KspError::InvalidHandle)
            }
            _ => Err(KspError::InvalidHandle),
        }
    }

    /// Removes the object behind `handle`; the handle is dead afterwards.
    pub fn remove(&self, handle: usize) -> KspResult<Arc<T>> {
        let (index, generation) = self.decode(handle)?;
        let mut slots = self.slots.write();
        let slot = match slots.entries.get_mut(index) {
            Some(slot) if slot.generation == generation => slot,
            _ => return Err(KspError::InvalidHandle),
        };
        let value = slot.value.take().ok_or(KspError::InvalidHandle)?;
        slot.generation = slot.generation.wrapping_add(1);
        slots.free.push(index as u32);
        slots.live -= 1;
        Ok(value)
    }

    /// Number of live objects.
    pub fn len(&self) -> usize {
        self.slots.read().live
    }
}

fn random_salt() -> u64 {
    let mut bytes = [0u8; 8];
    // A failing system RNG leaves the random part zero; validation still
    // rejects stale and foreign handles (the domain bits keep the tables
    // apart), the random part only adds unpredictability.
    if tsra_crypto::Rng::rand_bytes(&mut bytes).is_err() {
        tracing::warn!("random handle salt unavailable");
    }
    u64::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn insert_get_remove_round_trip() {
        let table = HandleTable::new(1);
        let h = table.insert(Arc::new(7u32)).expect("insert");
        assert_ne!(h, 0);
        assert_eq!(*table.get(h).expect("get"), 7);
        assert_eq!(*table.remove(h).expect("remove"), 7);
        assert_eq!(table.get(h), Err(KspError::InvalidHandle));
        assert_eq!(table.remove(h).map(|_| ()), Err(KspError::InvalidHandle));
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn stale_handle_is_rejected_after_slot_reuse() {
        let table = HandleTable::new(1);
        let first = table.insert(Arc::new(1u32)).expect("insert");
        table.remove(first).expect("remove");
        let second = table.insert(Arc::new(2u32)).expect("insert");
        assert_ne!(first, second, "a reused slot must get a new handle");
        assert_eq!(table.get(first), Err(KspError::InvalidHandle));
        assert_eq!(*table.get(second).expect("get"), 2);
    }

    #[test]
    fn forged_and_foreign_handles_are_rejected() {
        let a = HandleTable::new(1);
        let b = HandleTable::<u32>::new(2);
        let h = a.insert(Arc::new(1u32)).expect("insert");
        for forged in [0usize, 1, 2, usize::MAX, h ^ 1, h.wrapping_add(1 << 32)] {
            if forged != h {
                assert_eq!(a.get(forged), Err(KspError::InvalidHandle));
            }
        }
        assert_eq!(b.get(h), Err(KspError::InvalidHandle));
    }

    #[test]
    fn tables_stay_apart_whatever_the_random_salts() {
        // Zero random parts (a failed system RNG), and parts that would
        // cancel the domain bits if they reached them.
        for random in [[0, 0, 0], [3 << 30, 0, 1 << 30], [u64::MAX; 3]] {
            let providers = HandleTable::with_salt(random[0], 1);
            let keys = HandleTable::with_salt(random[1], 2);
            let secrets = HandleTable::with_salt(random[2], 3);
            let p = providers.insert(Arc::new(1u32)).expect("provider");
            let k = keys.insert(Arc::new(2u32)).expect("key");
            let s = secrets.insert(Arc::new(3u32)).expect("secret");
            for (table, own, foreign) in [
                (&providers, p, [k, s]),
                (&keys, k, [p, s]),
                (&secrets, s, [p, k]),
            ] {
                assert!(table.get(own).is_ok());
                for handle in foreign {
                    assert_eq!(table.get(handle), Err(KspError::InvalidHandle));
                }
            }
        }
    }

    #[test]
    fn handles_are_unique_while_live() {
        let table = HandleTable::new(1);
        let handles: HashSet<usize> = (0..1000)
            .map(|i| table.insert(Arc::new(i)).expect("insert"))
            .collect();
        assert_eq!(handles.len(), 1000);
        assert_eq!(table.len(), 1000);
    }

    #[test]
    fn concurrent_insert_get_remove() {
        let table = Arc::new(HandleTable::new(1));
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let table = Arc::clone(&table);
                std::thread::spawn(move || {
                    for i in 0..2000u32 {
                        let h = table.insert(Arc::new(t * 10_000 + i)).expect("insert");
                        assert_eq!(*table.get(h).expect("get"), t * 10_000 + i);
                        table.remove(h).expect("remove");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("thread");
        }
        assert_eq!(table.len(), 0);
    }
}
