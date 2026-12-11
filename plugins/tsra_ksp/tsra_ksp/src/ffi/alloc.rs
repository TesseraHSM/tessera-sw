// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Memory handed to CNG callers and released through `NCryptFreeBuffer`.
//!
//! Every block the provider returns is recorded in a registry keyed by its
//! address. `NCryptFreeBuffer` only releases a pointer found there, so a
//! foreign pointer, an interior pointer or a second free of the same block is
//! rejected with `NTE_INVALID_PARAMETER` instead of corrupting the heap.
//! Enumeration state (`ppEnumState` of `NCryptEnumKeys`) lives in the same
//! registry and is resolved the same way, never by dereferencing the caller's
//! pointer.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::LazyLock;

use parking_lot::Mutex;
use windows::Win32::Security::Cryptography::CERT_KEY_SPEC;
use windows::Win32::Security::Cryptography::NCRYPT_ALGORITHM_NAME_CLASS;
use windows::Win32::Security::Cryptography::NCRYPT_OPERATION;
use windows::Win32::Security::Cryptography::NCryptAlgorithmName;
use windows::Win32::Security::Cryptography::NCryptKeyName;
use windows::core::PWSTR;

use crate::error::KspError;
use crate::error::KspResult;

/// Snapshot-based cursor behind an `NCryptEnumKeys` enumeration.
pub struct EnumKeysState {
    /// Provider the enumeration was started on.
    pub provider_id: u64,
    /// Remaining entries: (key name, algorithm name, flags).
    pub entries: Vec<(String, String, u32)>,
    /// Index of the next entry to return.
    pub next: usize,
}

enum Published {
    Block(#[allow(dead_code)] Box<[u64]>),
    EnumKeys(Box<EnumKeysState>),
}

static REGISTRY: LazyLock<Mutex<HashMap<usize, Published>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Releases a pointer previously returned by this provider.
pub fn free(ptr: *mut c_void) -> KspResult<()> {
    if ptr.is_null() {
        return Err(KspError::InvalidParameter);
    }
    let removed = REGISTRY.lock().remove(&(ptr as usize));
    match removed {
        Some(published) => {
            drop(published);
            Ok(())
        }
        None => Err(KspError::InvalidParameter),
    }
}

/// Number of blocks currently owned by callers (for leak tests).
pub fn outstanding() -> usize {
    REGISTRY.lock().len()
}

/// An 8-byte aligned, zeroed block of at least `bytes` bytes.
fn new_block(bytes: usize) -> Box<[u64]> {
    vec![0u64; bytes.div_ceil(size_of::<u64>()).max(1)].into_boxed_slice()
}

fn publish(mut block: Box<[u64]>) -> *mut c_void {
    let ptr = block.as_mut_ptr().cast::<c_void>();
    REGISTRY
        .lock()
        .insert(ptr as usize, Published::Block(block));
    ptr
}

fn utf16z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Lays out `count` records of `T` followed by NUL-terminated strings.
struct Layout {
    block: Box<[u64]>,
    string_offset: usize,
}

impl Layout {
    fn new<T>(count: usize, strings: &[Vec<u16>]) -> KspResult<Self> {
        let header = count
            .checked_mul(size_of::<T>())
            .ok_or(KspError::NoMemory)?;
        let text: usize = strings
            .iter()
            .map(|s| std::mem::size_of_val(s.as_slice()))
            .sum();
        let total = header.checked_add(text).ok_or(KspError::NoMemory)?;
        Ok(Self {
            block: new_block(total),
            string_offset: header,
        })
    }

    fn base(&mut self) -> *mut u8 {
        self.block.as_mut_ptr().cast::<u8>()
    }

    /// Copies `s` into the string area and returns its address.
    fn push_string(&mut self, s: &[u16]) -> PWSTR {
        let bytes = std::mem::size_of_val(s);
        let offset = self.string_offset;
        debug_assert!(offset + bytes <= std::mem::size_of_val(&*self.block));
        // SAFETY: the block was sized for the header plus every string, and
        // `offset` stays within it; the area is 2-byte aligned because the
        // header is a multiple of 8 bytes.
        let dst = unsafe { self.base().add(offset) }.cast::<u16>();
        // SAFETY: `dst` has room for `s.len()` code units (see above).
        unsafe { std::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len()) };
        self.string_offset += bytes;
        PWSTR(dst)
    }

    fn write_record<T>(&mut self, index: usize, record: T) {
        // SAFETY: the header holds `count` records of `T`, the block is
        // 8-byte aligned and `T` has at most 8-byte alignment.
        unsafe { self.base().cast::<T>().add(index).write(record) };
    }
}

/// One algorithm reported by `NCryptEnumAlgorithms`.
pub struct AlgorithmEntry<'a> {
    /// CNG algorithm identifier.
    pub name: &'a str,
    /// `NCRYPT_*_INTERFACE` class.
    pub class: u32,
    /// `NCRYPT_*_OPERATION` bits.
    pub operations: u32,
}

/// Publishes an `NCryptAlgorithmName` array.
pub fn algorithm_names(
    entries: &[AlgorithmEntry<'_>],
) -> KspResult<(*mut NCryptAlgorithmName, u32)> {
    let count = u32::try_from(entries.len()).map_err(|_| KspError::Internal)?;
    let strings: Vec<Vec<u16>> = entries.iter().map(|e| utf16z(e.name)).collect();
    let mut layout = Layout::new::<NCryptAlgorithmName>(entries.len(), &strings)?;
    for (index, (entry, name)) in entries.iter().zip(&strings).enumerate() {
        let psz = layout.push_string(name);
        layout.write_record(
            index,
            NCryptAlgorithmName {
                pszName: psz,
                dwClass: NCRYPT_ALGORITHM_NAME_CLASS(entry.class),
                dwAlgOperations: NCRYPT_OPERATION(entry.operations),
                dwFlags: 0,
            },
        );
    }
    Ok((publish(layout.block).cast(), count))
}

/// Publishes one `NCryptKeyName` record.
pub fn key_name(name: &str, algorithm: &str, flags: u32) -> KspResult<*mut NCryptKeyName> {
    let strings = [utf16z(name), utf16z(algorithm)];
    let mut layout = Layout::new::<NCryptKeyName>(1, &strings)?;
    let psz_name = layout.push_string(&strings[0]);
    let psz_alg = layout.push_string(&strings[1]);
    layout.write_record(
        0,
        NCryptKeyName {
            pszName: psz_name,
            pszAlgid: psz_alg,
            dwLegacyKeySpec: CERT_KEY_SPEC(0),
            dwFlags: flags,
        },
    );
    Ok(publish(layout.block).cast())
}

/// Registers new enumeration state and returns its opaque pointer.
pub fn new_enum_state(state: EnumKeysState) -> *mut c_void {
    let mut boxed = Box::new(state);
    let ptr = (&mut *boxed as *mut EnumKeysState).cast::<c_void>();
    REGISTRY
        .lock()
        .insert(ptr as usize, Published::EnumKeys(boxed));
    ptr
}

/// Runs `f` on the enumeration state registered at `ptr`.
pub fn with_enum_state<R>(
    ptr: *mut c_void,
    f: impl FnOnce(&mut EnumKeysState) -> KspResult<R>,
) -> KspResult<R> {
    let mut registry = REGISTRY.lock();
    match registry.get_mut(&(ptr as usize)) {
        Some(Published::EnumKeys(state)) => f(state),
        _ => Err(KspError::InvalidParameter),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_wide(p: PWSTR) -> String {
        // SAFETY: `p` points into a live published block, NUL-terminated.
        unsafe { p.to_string() }.expect("utf16")
    }

    #[test]
    fn algorithm_names_are_laid_out_and_freed_once() {
        let entries = [
            AlgorithmEntry {
                name: "ECDSA_P256",
                class: 5,
                operations: 0x10,
            },
            AlgorithmEntry {
                name: "AES",
                class: 1,
                operations: 1,
            },
        ];
        let (ptr, count) = algorithm_names(&entries).expect("names");
        let published = |p: *mut NCryptAlgorithmName| REGISTRY.lock().contains_key(&(p as usize));
        assert!(
            published(ptr),
            "the block is registered for NCryptFreeBuffer"
        );
        assert_eq!(count, 2);
        // SAFETY: the block holds `count` records.
        let records = unsafe { std::slice::from_raw_parts(ptr, count as usize) };
        assert_eq!(read_wide(records[0].pszName), "ECDSA_P256");
        assert_eq!(records[0].dwClass.0, 5);
        assert_eq!(read_wide(records[1].pszName), "AES");
        assert_eq!(records[1].dwAlgOperations.0, 1);
        free(ptr.cast()).expect("free");
        assert!(!published(ptr), "freeing unregisters the block");
        assert_eq!(free(ptr.cast()), Err(KspError::InvalidParameter));
    }

    #[test]
    fn foreign_and_interior_pointers_are_not_freed() {
        let ptr = key_name("k", "AES", 0).expect("name");
        let mut local = 0u64;
        assert_eq!(
            free((&mut local as *mut u64).cast()),
            Err(KspError::InvalidParameter)
        );
        // SAFETY: only the address is computed; it is not dereferenced.
        let interior = unsafe { ptr.cast::<u8>().add(8) }.cast();
        assert_eq!(free(interior), Err(KspError::InvalidParameter));
        assert_eq!(free(std::ptr::null_mut()), Err(KspError::InvalidParameter));
        free(ptr.cast()).expect("free");
    }

    #[test]
    fn enum_state_is_resolved_only_through_the_registry() {
        let ptr = new_enum_state(EnumKeysState {
            provider_id: 3,
            entries: vec![("a".into(), "AES".into(), 0)],
            next: 0,
        });
        let next = with_enum_state(ptr, |s| {
            s.next += 1;
            Ok(s.next)
        })
        .expect("state");
        assert_eq!(next, 1);
        let mut fake = 0u64;
        assert!(with_enum_state((&mut fake as *mut u64).cast(), |_| Ok(())).is_err());
        free(ptr).expect("free");
        assert!(with_enum_state(ptr, |_| Ok(())).is_err());
    }
}
